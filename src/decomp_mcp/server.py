from __future__ import annotations

import time
from typing import Annotated, Any, Callable, Literal

import anyio
from mcp.server.fastmcp import Context, FastMCP
from pydantic import Field

from .ghidra_runner import clear_cache as clear_cache_impl
from .ghidra_runner import decompile_binary as decompile_binary_impl
from .ida_runner import decompile_ida as decompile_ida_impl
from .jadx_runner import decompile_apk as decompile_apk_impl
from .logging_config import configure_logging, get_logger
from .models import DecompileRequest, IdaRequest, JadxRequest


mcp = FastMCP("decomp-mcp")
logger = get_logger("server")

# How often to emit a keep-alive progress notification during a long decompile.
# Ghidra/jadx run as a single blocking subprocess, so without this the client's
# MCP tool timeout can fire before a deep decompile finishes.
HEARTBEAT_SEC = 15


@mcp.tool()
async def decompile_binary(
    binary_path: Annotated[
        str,
        Field(
            description=(
                "Path to the native binary (ELF/Mach-O/PE) to decompile. In the default "
                "docker-worker mode this is a host path under an allowed input root; in "
                "container-server mode it is a /input/... path."
            )
        ),
    ],
    output_name: Annotated[
        str | None,
        Field(description="Human-friendly artifact name; defaults to the binary's stem."),
    ] = None,
    force: Annotated[
        bool,
        Field(description="Regenerate the artifact even if a matching cached one exists."),
    ] = False,
    profile: Annotated[
        Literal["fast", "default", "deep"],
        Field(
            description=(
                "Timeout preset used when explicit timeouts are omitted. "
                "fast=300s total/20s per-function, default=1200s/60s, deep=3600s/120s."
            )
        ),
    ] = "default",
    include_autonamed: Annotated[
        bool,
        Field(description="Include Ghidra auto-named functions (FUN_*/sub_*) in the output."),
    ] = True,
    filter_regex: Annotated[
        str | None,
        Field(description="Only decompile functions whose NAME matches this regex."),
    ] = None,
    min_function_size: Annotated[
        int,
        Field(description="Skip functions smaller than this many addresses."),
    ] = 0,
    max_functions: Annotated[
        int | None,
        Field(description="Cap the number of functions decompiled (useful for huge binaries)."),
    ] = None,
    single_file: Annotated[
        bool,
        Field(description="Also write combined/all.c with every decompiled function concatenated."),
    ] = False,
    total_timeout_sec: Annotated[
        int | None,
        Field(description="Overall Ghidra subprocess timeout; overrides the profile default."),
    ] = None,
    function_timeout_sec: Annotated[
        int | None,
        Field(description="Per-function decompiler timeout; overrides the profile default."),
    ] = None,
    ctx: Context | None = None,
) -> dict:
    """Decompile a native binary with Ghidra into a reusable, file-first artifact.

    This tool does NOT return decompiled source. It runs Ghidra headless, writes an
    artifact directory to disk, and returns paths plus a triage summary. After it
    returns, use your own file tools to read `index_path` (index.json) for the full
    function list, then open only the `functions/*.c` files you need — pseudocode
    bodies are never inlined into this response.

    Response fields:
      - status: "ok" (no function FAILED to decompile — note some may be
        intentionally skipped by filter_regex/max_functions/min_function_size/
        include_autonamed, so check stats.skipped and the per-function status in
        index.json), "partial" (some functions failed; see failures.json), or
        "failed" (nothing usable).
      - cache_hit: true when a prior matching artifact was reused (status still
        reflects that artifact's real quality, ok/partial).
      - artifact_dir / manifest_path / index_path: host paths to read.
      - highlights: entry-point candidates (main/entry/exports) to start from.
      - next_steps: what to do next given the status.
      - warnings, stats: triage details.
      - debug: in-container paths, only useful for troubleshooting.

    Repeated calls with the same binary and options return the cached artifact
    unless force=true.
    """
    kwargs = dict(
        binary_path=binary_path,
        output_name=output_name,
        force=force,
        profile=profile,
        include_autonamed=include_autonamed,
        filter_regex=filter_regex,
        min_function_size=min_function_size,
        max_functions=max_functions,
        single_file=single_file,
        total_timeout_sec=total_timeout_sec,
        function_timeout_sec=function_timeout_sec,
    )
    total = DecompileRequest(**kwargs).effective_total_timeout_sec()
    return await _run_tool(
        ctx=ctx,
        tool_name="decompile_binary",
        target=binary_path,
        profile=profile,
        total_timeout_sec=total,
        fn=lambda: decompile_binary_impl(**kwargs),
    )


@mcp.tool()
async def decompile_apk(
    apk_path: Annotated[
        str,
        Field(
            description=(
                "Path to the Android/Java input (APK/DEX/JAR/AAR/AAB/CLASS) to decompile. "
                "Host path in docker-worker mode, /input/... path in container-server mode."
            )
        ),
    ],
    output_name: Annotated[
        str | None,
        Field(description="Human-friendly artifact name; defaults to the input's stem."),
    ] = None,
    force: Annotated[
        bool,
        Field(description="Regenerate the artifact even if a matching cached one exists."),
    ] = False,
    profile: Annotated[
        Literal["fast", "default", "deep"],
        Field(
            description=(
                "Timeout preset for the jadx run when total_timeout_sec is omitted. "
                "fast=600s, default=1800s, deep=5400s (jadx defaults exceed Ghidra's)."
            )
        ),
    ] = "default",
    deobf: Annotated[
        bool,
        Field(
            description=(
                "Enable jadx --deobf. External .jobf mappings are always ignored so the "
                "cache key stays stable."
            )
        ),
    ] = True,
    show_bad_code: Annotated[
        bool,
        Field(description="Pass jadx --show-bad-code to emit partially-failed methods."),
    ] = False,
    include_resources: Annotated[
        bool,
        Field(
            description=(
                "Decode resources too. When false (default) runs with --no-res; when true "
                "also writes resources.json and strings.json."
            )
        ),
    ] = False,
    classes_filter: Annotated[
        str | None,
        Field(description="Only index classes whose fully-qualified 'package.ClassName' matches this regex."),
    ] = None,
    max_classes: Annotated[
        int | None,
        Field(description="Cap the number of indexed classes."),
    ] = None,
    single_file: Annotated[
        bool,
        Field(description="Also write combined/all.java with every class concatenated."),
    ] = False,
    total_timeout_sec: Annotated[
        int | None,
        Field(description="Overall jadx subprocess timeout; overrides the profile default."),
    ] = None,
    ctx: Context | None = None,
) -> dict:
    """Decompile an Android/Java input with jadx into a reusable, file-first artifact.

    Like decompile_binary, this returns paths and a triage summary — NOT source. After
    it returns, read `index_path` (index.json) for the `classes` array, then open only
    the `sources/<pkg>/<Class>.java` files you need.

    The response shape matches decompile_binary (status, cache_hit, artifact_dir,
    manifest_path, index_path, highlights, next_steps, warnings, stats, debug), except
    per-item details live under a `classes` array instead of `functions`.
    """
    kwargs = dict(
        binary_path=apk_path,
        output_name=output_name,
        force=force,
        profile=profile,
        deobf=deobf,
        show_bad_code=show_bad_code,
        include_resources=include_resources,
        classes_filter=classes_filter,
        max_classes=max_classes,
        single_file=single_file,
        total_timeout_sec=total_timeout_sec,
    )
    total = JadxRequest(**kwargs).effective_total_timeout_sec()
    return await _run_tool(
        ctx=ctx,
        tool_name="decompile_apk",
        target=apk_path,
        profile=profile,
        total_timeout_sec=total,
        fn=lambda: decompile_apk_impl(**kwargs),
    )


@mcp.tool()
async def decompile_ida(
    binary_path: Annotated[
        str,
        Field(
            description=(
                "Host path to the native binary (ELF/Mach-O/PE) to decompile, under an "
                "allowed input root. IDA always runs on the host, never in the Docker "
                "worker, so this is a host path in every execution mode."
            )
        ),
    ],
    output_name: Annotated[
        str | None,
        Field(description="Human-friendly artifact name; defaults to the binary's stem."),
    ] = None,
    force: Annotated[
        bool,
        Field(description="Regenerate the artifact even if a matching cached one exists."),
    ] = False,
    profile: Annotated[
        Literal["fast", "default", "deep"],
        Field(
            description=(
                "Timeout preset used when total_timeout_sec is omitted. "
                "fast=300s, default=1200s, deep=3600s."
            )
        ),
    ] = "default",
    include_autonamed: Annotated[
        bool,
        Field(description="Include IDA auto-named functions (sub_*/nullsub_*) in the output."),
    ] = True,
    filter_regex: Annotated[
        str | None,
        Field(description="Only decompile functions whose NAME matches this regex."),
    ] = None,
    min_function_size: Annotated[
        int,
        Field(description="Skip functions smaller than this many bytes."),
    ] = 0,
    max_functions: Annotated[
        int | None,
        Field(description="Cap the number of functions decompiled (useful for huge binaries)."),
    ] = None,
    max_function_size: Annotated[
        int,
        Field(
            description=(
                "Skip functions larger than this many bytes; 0 disables the cap. Hex-Rays "
                "runs as an uninterruptible in-process call, so this is the only way to "
                "avoid stalling on a pathological function short of the total timeout."
            )
        ),
    ] = 0,
    single_file: Annotated[
        bool,
        Field(description="Also write combined/all.c with every decompiled function concatenated."),
    ] = False,
    run_auto_analysis: Annotated[
        bool,
        Field(
            description=(
                "Run IDA's full auto-analysis before decompiling. Turning this off is much "
                "faster but yields far worse pseudocode."
            )
        ),
    ] = True,
    keep_idb: Annotated[
        bool,
        Field(
            description=(
                "Keep the generated database at idb/<name>.i64 inside the artifact so it can "
                "be reopened in IDA or an idalib MCP server. Not part of the cache key: a "
                "cached artifact keeps whatever its first run produced, so use force=true to "
                "change it."
            )
        ),
    ] = True,
    total_timeout_sec: Annotated[
        int | None,
        Field(description="Overall IDA subprocess timeout; overrides the profile default."),
    ] = None,
    ctx: Context | None = None,
) -> dict:
    """Decompile a native binary with IDA Pro (Hex-Rays) into a reusable, file-first artifact.

    Same contract as decompile_binary — this returns paths and a triage summary, NOT
    source. Read `index_path` (index.json) for the full function list, then open only
    the `functions/*.c` files you need.

    Use this instead of decompile_binary when you want Hex-Rays output specifically, or
    as a second opinion on functions Ghidra failed on. Both native engines write the
    same artifact layout, so their index.json files have identical fields — but match
    functions up by NAME, not address: the two engines pick different image bases for
    position-independent binaries, so the same function often has different addresses
    in a Ghidra artifact and an IDA one.

    Requirements: IDA Pro 9.0+ installed on the host, launched once to accept the
    license, with the `idapro` (idalib) wheel installed and activated. Point
    DECOMP_MCP_IDA_PYTHON at that interpreter if it is not the one running this server.
    Runs are serialized because idalib holds one database and one license seat per
    process. If the response warns that idalib is unavailable, that setup is missing.

    Repeated calls with the same binary and options return the cached artifact
    unless force=true.
    """
    kwargs = dict(
        binary_path=binary_path,
        output_name=output_name,
        force=force,
        profile=profile,
        include_autonamed=include_autonamed,
        filter_regex=filter_regex,
        min_function_size=min_function_size,
        max_functions=max_functions,
        max_function_size=max_function_size,
        single_file=single_file,
        run_auto_analysis=run_auto_analysis,
        keep_idb=keep_idb,
        total_timeout_sec=total_timeout_sec,
    )
    total = IdaRequest(**kwargs).effective_total_timeout_sec()
    return await _run_tool(
        ctx=ctx,
        tool_name="decompile_ida",
        target=binary_path,
        profile=profile,
        total_timeout_sec=total,
        fn=lambda: decompile_ida_impl(**kwargs),
    )


@mcp.tool()
def clear_cache(
    target: Annotated[
        Literal["all", "failed"],
        Field(description="'failed' removes only failed artifacts; 'all' removes every artifact."),
    ] = "failed",
    older_than_days: Annotated[
        int | None,
        Field(description="Only remove artifacts whose mtime is older than this many days."),
    ] = None,
) -> dict:
    """Delete cached decompilation artifacts under the active output root.

    Engine-agnostic: Ghidra, jadx, and IDA artifacts share one artifact root. Returns
    the number and ids of removed artifacts. This is fast and does not need progress
    reporting, so it stays synchronous.
    """
    result = clear_cache_impl(target=target, older_than_days=older_than_days)
    logger.info("clear_cache target=%s removed=%s", target, result.get("removed"))
    return result


async def _run_tool(
    ctx: Context | None,
    tool_name: str,
    target: str,
    profile: str,
    total_timeout_sec: int,
    fn: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    """Run a blocking decompile off the event loop while emitting keep-alive progress."""
    started = time.monotonic()
    logger.info(
        "tool=%s start target=%s profile=%s total_timeout=%ss",
        tool_name,
        _basename(target),
        profile,
        total_timeout_sec,
    )
    try:
        result = await _with_heartbeat(ctx, tool_name, total_timeout_sec, fn)
    except Exception as exc:
        logger.exception("tool=%s error target=%s: %s", tool_name, _basename(target), exc)
        raise

    duration = round(time.monotonic() - started, 3)
    logger.info(
        "tool=%s done status=%s cache_hit=%s artifact_id=%s duration=%ss warnings=%d",
        tool_name,
        result.get("status"),
        result.get("cache_hit"),
        result.get("artifact_id"),
        duration,
        len(result.get("warnings") or []),
    )
    return result


async def _with_heartbeat(
    ctx: Context | None,
    tool_name: str,
    total_timeout_sec: int,
    fn: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    started = time.monotonic()

    async def heartbeat() -> None:
        while True:
            await anyio.sleep(HEARTBEAT_SEC)
            elapsed = time.monotonic() - started
            await _safe_progress(
                ctx,
                progress=elapsed,
                total=total_timeout_sec,
                message=f"{tool_name}: {int(elapsed)}s elapsed (timeout {total_timeout_sec}s)",
            )

    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(heartbeat)
            result = await anyio.to_thread.run_sync(fn)
            tg.cancel_scope.cancel()
        return result
    except BaseExceptionGroup as group:
        # A lone runner error (e.g. a bad-path ValueError) would otherwise reach
        # the client as an opaque "unhandled errors in a TaskGroup" message.
        # Surface the real, actionable exception instead.
        if len(group.exceptions) == 1:
            raise group.exceptions[0] from None
        raise


async def _safe_progress(
    ctx: Context | None,
    progress: float,
    total: float,
    message: str,
) -> None:
    """Report progress, tolerating clients that sent no progress token."""
    if ctx is None:
        return
    try:
        await ctx.report_progress(progress=min(progress, total), total=total, message=message)
    except Exception:
        pass


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1] if path else path


def main() -> None:
    configure_logging()
    mcp.run()
