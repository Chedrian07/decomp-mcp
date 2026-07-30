"""Host-local IDA engine.

Unlike Ghidra and jadx, IDA is never run inside the bundled Docker worker: it cannot
be redistributed in an image, and a license is tied to the host it was activated on.
``IdaRunner`` therefore always shells out to an interpreter on the host that has the
``idapro`` (idalib) wheel installed, while still writing into the same artifact root
the other engines use so ``clear_cache`` stays engine agnostic.

The heavy lifting happens in ``ida_scripts/decompile_artifacts.py``, which runs in a
child process because idalib is single-threaded, allows one database per process, and
holds a license seat while a database is open.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__
from .cache import (
    ArtifactLock,
    atomic_write_json,
    check_cache,
    finalize_artifact,
    make_tmp_artifact_dir,
    read_json,
)
from .hashing import artifact_id as make_artifact_id
from .hashing import canonical_json_hash, sha256_file
from .logging_config import get_logger
from .models import ArtifactStats, IdaArtifactOptions, IdaRequest
from .native_artifact import stats_from_artifact_dir, status_from_stats
from .paths import artifacts_root, ida_script_dir, input_root, output_root
from .response import build_response


SCHEMA_VERSION = "1.0"
ENGINE_RESULT_NAME = "engine_result.json"

# idalib serialises on a single license seat and one database per process, so only
# one IDA run may be in flight per artifact root. Reusing ArtifactLock with a
# reserved id gives us a cross-process gate for free; real artifact ids always look
# like "<stem>-<12 hex>-<8 hex>", so they cannot collide with this name.
ENGINE_LOCK_ID = "ida-engine"

# The IDB is always created next to the file IDA opens, so the input is copied into
# the artifact under this directory rather than opened in place: input roots are
# treated as read-only.
IDB_DIRNAME = "idb"

logger = get_logger("ida")

_version_cache: dict[tuple[str, str], str] = {}


def decompile_ida(**kwargs: Any) -> dict[str, Any]:
    return IdaRunner.for_execution_mode().decompile(IdaRequest(**kwargs))


class IdaRunner:
    def __init__(self, input_roots: list[Path], base_output: Path):
        self.input_roots = input_roots
        self.base_output = base_output
        self.artifacts_dir = artifacts_root(self.base_output)

    @classmethod
    def for_execution_mode(cls) -> "IdaRunner":
        """Pick input/output roots for the active mode; execution stays on the host."""
        if _execution_mode() == "docker-worker":
            from .docker_worker import allowed_input_roots, host_output_root

            return cls(input_roots=allowed_input_roots(), base_output=host_output_root())
        return cls(input_roots=[input_root()], base_output=output_root())

    def decompile(self, request: IdaRequest) -> dict[str, Any]:
        from .docker_worker import resolve_host_binary_path

        started = time.monotonic()
        binary = resolve_host_binary_path(request.binary_path, self.input_roots)
        binary_sha256 = sha256_file(binary)
        total_timeout_sec = request.effective_total_timeout_sec()
        script_path = ida_script_dir() / "decompile_artifacts.py"
        script_sha256 = sha256_file(script_path) if script_path.exists() else "missing"
        ida_python = _ida_python()
        ida_install_dir = _ida_install_dir()
        ida_version = _detect_ida_version(ida_python, ida_install_dir)

        artifact_options = IdaArtifactOptions(
            ida_version=ida_version,
            decomp_mcp_version=__version__,
            script_sha256=script_sha256,
            profile=request.profile,
            include_autonamed=request.include_autonamed,
            filter_regex=request.filter_regex,
            min_function_size=request.min_function_size,
            max_functions=request.max_functions,
            single_file=request.single_file,
            max_function_size=request.max_function_size,
            run_auto_analysis=request.run_auto_analysis,
        )
        options_hash = canonical_json_hash(artifact_options.to_hash_payload())
        display_name = request.output_name or binary.stem
        artifact_id = make_artifact_id(display_name, binary_sha256, options_hash)
        final_dir = self.artifacts_dir / artifact_id
        logger.info(
            "decompile_ida start artifact_id=%s binary=%s profile=%s total_timeout=%ss force=%s",
            artifact_id,
            binary.name,
            request.profile,
            total_timeout_sec,
            request.force,
        )

        with ArtifactLock(self.artifacts_dir, artifact_id):
            if not request.force:
                cached_manifest = check_cache(final_dir, binary_sha256, options_hash)
                if cached_manifest is not None:
                    cached_status = cached_manifest.get("status", "ok")
                    logger.info(
                        "decompile_ida cache hit artifact_id=%s status=%s", artifact_id, cached_status
                    )
                    return self._response(
                        status=cached_status,
                        artifact_id=artifact_id,
                        artifact_dir=final_dir,
                        binary_sha256=binary_sha256,
                        cache_hit=True,
                        stats=cached_manifest.get("stats", {}),
                        warnings=cached_manifest.get("warnings", []),
                    )

            tmp_dir = make_tmp_artifact_dir(self.artifacts_dir, artifact_id)
            common = dict(
                request=request,
                binary=binary,
                binary_sha256=binary_sha256,
                artifact_id=artifact_id,
                tmp_dir=tmp_dir,
                artifact_options=artifact_options,
                options_hash=options_hash,
                ida_version=ida_version,
            )
            try:
                result = self._run_into_tmp(
                    total_timeout_sec=total_timeout_sec,
                    started=started,
                    script_path=script_path,
                    ida_python=ida_python,
                    ida_install_dir=ida_install_dir,
                    **common,
                )
                finalize_artifact(tmp_dir, final_dir, force=True)
                logger.info(
                    "decompile_ida done artifact_id=%s status=%s stats=%s warnings=%d",
                    artifact_id,
                    result["status"],
                    result["stats"],
                    len(result["warnings"]),
                )
                return self._response(
                    status=result["status"],
                    artifact_id=artifact_id,
                    artifact_dir=final_dir,
                    binary_sha256=binary_sha256,
                    cache_hit=False,
                    stats=result["stats"],
                    warnings=result["warnings"],
                )
            except Exception as exc:
                logger.exception("decompile_ida failed artifact_id=%s: %s", artifact_id, exc)
                failure = self._write_runner_failure(started=started, error=str(exc), **common)
                finalize_artifact(tmp_dir, final_dir, force=True)
                return self._response(
                    status="failed",
                    artifact_id=artifact_id,
                    artifact_dir=final_dir,
                    binary_sha256=binary_sha256,
                    cache_hit=False,
                    stats=failure["stats"],
                    warnings=failure["warnings"],
                )

    def _run_into_tmp(
        self,
        request: IdaRequest,
        binary: Path,
        binary_sha256: str,
        artifact_id: str,
        tmp_dir: Path,
        artifact_options: IdaArtifactOptions,
        options_hash: str,
        total_timeout_sec: int,
        started: float,
        ida_version: str,
        script_path: Path,
        ida_python: str,
        ida_install_dir: str | None,
    ) -> dict[str, Any]:
        self._prepare_artifact_dirs(tmp_dir)
        runner_log = tmp_dir / "logs" / "runner.log"
        ida_log = tmp_dir / "logs" / "ida.log"

        if not script_path.exists():
            raise FileNotFoundError(f"IDA script not found at {script_path}")
        if shutil.which(ida_python) is None and not Path(ida_python).exists():
            raise FileNotFoundError(
                f"IDA interpreter not found: {ida_python}. Set DECOMP_MCP_IDA_PYTHON to a "
                "Python that has the idapro (idalib) wheel installed."
            )

        working_binary = tmp_dir / IDB_DIRNAME / binary.name
        shutil.copy2(binary, working_binary)

        script_options_path = tmp_dir / "options.json"
        atomic_write_json(
            script_options_path,
            {
                "artifact_id": artifact_id,
                "binary_path": str(working_binary),
                "binary_sha256": binary_sha256,
                "ida_version": ida_version,
                "include_autonamed": request.include_autonamed,
                "filter_regex": request.filter_regex,
                "min_function_size": request.min_function_size,
                "max_functions": request.max_functions,
                "single_file": request.single_file,
                "max_function_size": request.max_function_size,
                "run_auto_analysis": request.run_auto_analysis,
                "keep_idb": request.keep_idb,
            },
        )

        command = [ida_python, str(script_path), str(tmp_dir), str(script_options_path)]
        env = dict(os.environ)
        if ida_install_dir:
            env["IDADIR"] = ida_install_dir
        _append_log(runner_log, f"running: {' '.join(command)}\n")

        timeout_error = None
        completed = None
        with ArtifactLock(self.artifacts_dir, ENGINE_LOCK_ID), ida_log.open("ab") as ida_handle:
            try:
                completed = subprocess.run(
                    command,
                    stdout=ida_handle,
                    stderr=subprocess.STDOUT,
                    check=False,
                    timeout=total_timeout_sec,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                timeout_error = f"IDA timed out after {total_timeout_sec} seconds"
                _append_log(runner_log, f"{timeout_error}: {exc}\n")

        engine_warnings = self._consume_engine_result(tmp_dir)
        self._cleanup_idb_dir(tmp_dir, working_binary, keep_idb=request.keep_idb)

        if timeout_error:
            warnings = [timeout_error, *engine_warnings]
            stats = ArtifactStats(duration_sec=round(time.monotonic() - started, 3))
            self._write_manifest_and_minimal_outputs(
                request=request,
                binary=binary,
                binary_sha256=binary_sha256,
                artifact_id=artifact_id,
                tmp_dir=tmp_dir,
                artifact_options=artifact_options,
                options_hash=options_hash,
                ida_version=ida_version,
                status="failed",
                stats=stats,
                warnings=warnings,
            )
            return {"status": "failed", "stats": stats.to_dict(), "warnings": warnings}

        if completed is None:
            raise RuntimeError("the IDA worker did not return a subprocess result")

        warnings = list(engine_warnings)
        if completed.returncode != 0:
            warnings.append(f"IDA exited with code {completed.returncode}; see logs/ida.log")

        index_path = tmp_dir / "index.json"
        if not index_path.exists():
            warnings.append("IDA did not produce index.json")
            atomic_write_json(
                index_path,
                {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "engine": "ida", "functions": []},
            )
        failures_path = tmp_dir / "failures.json"
        if not failures_path.exists():
            atomic_write_json(failures_path, {"artifact_id": artifact_id, "failures": []})
        self._write_empty_metadata_outputs(tmp_dir, artifact_id)

        stats = stats_from_artifact_dir(tmp_dir, duration_sec=round(time.monotonic() - started, 3))
        status = status_from_stats(stats, completed.returncode, warnings)
        if stats.failed:
            warnings.append(f"{stats.failed} functions failed to decompile; see failures.json")

        self._write_manifest(
            request=request,
            binary=binary,
            binary_sha256=binary_sha256,
            artifact_id=artifact_id,
            tmp_dir=tmp_dir,
            artifact_options=artifact_options,
            options_hash=options_hash,
            ida_version=ida_version,
            status=status,
            stats=stats,
            warnings=warnings,
        )
        return {"status": status, "stats": stats.to_dict(), "warnings": warnings}

    def _consume_engine_result(self, tmp_dir: Path) -> list[str]:
        """Read the child's out-of-band warnings, then drop the file.

        engine_result.json is a runner/worker detail, so it never reaches the
        finished artifact directory.
        """
        path = tmp_dir / ENGINE_RESULT_NAME
        if not path.exists():
            return []
        try:
            payload = read_json(path)
        except (OSError, json.JSONDecodeError):
            payload = {}
        finally:
            path.unlink(missing_ok=True)
        warnings = payload.get("warnings") or []
        return [str(warning) for warning in warnings if warning]

    def _cleanup_idb_dir(self, tmp_dir: Path, working_binary: Path, keep_idb: bool) -> None:
        """Drop the input copy, and the database too unless the caller wants it."""
        idb_dir = tmp_dir / IDB_DIRNAME
        working_binary.unlink(missing_ok=True)
        if not keep_idb:
            shutil.rmtree(idb_dir, ignore_errors=True)
            return
        if not idb_dir.is_dir():
            return
        # An unpacked database (.id0/.id1/.nam/.til) is what a killed run leaves behind,
        # typically after a timeout. Those files are useless without the packed .i64.
        for path in sorted(idb_dir.glob("*")):
            if path.is_file() and path.suffix in {".id0", ".id1", ".id2", ".nam", ".til"}:
                path.unlink(missing_ok=True)
        if not any(idb_dir.iterdir()):
            idb_dir.rmdir()

    def _write_runner_failure(
        self,
        request: IdaRequest,
        binary: Path,
        binary_sha256: str,
        artifact_id: str,
        tmp_dir: Path,
        artifact_options: IdaArtifactOptions,
        options_hash: str,
        ida_version: str,
        started: float,
        error: str,
    ) -> dict[str, Any]:
        self._prepare_artifact_dirs(tmp_dir)
        _append_log(tmp_dir / "logs" / "runner.log", f"runner failure: {error}\n")
        stats = ArtifactStats(duration_sec=round(time.monotonic() - started, 3))
        warnings = [error]
        self._write_manifest_and_minimal_outputs(
            request=request,
            binary=binary,
            binary_sha256=binary_sha256,
            artifact_id=artifact_id,
            tmp_dir=tmp_dir,
            artifact_options=artifact_options,
            options_hash=options_hash,
            ida_version=ida_version,
            status="failed",
            stats=stats,
            warnings=warnings,
        )
        return {"stats": stats.to_dict(), "warnings": warnings}

    def _write_manifest_and_minimal_outputs(self, **kwargs: Any) -> None:
        tmp_dir: Path = kwargs["tmp_dir"]
        artifact_id: str = kwargs["artifact_id"]
        index = tmp_dir / "index.json"
        failures = tmp_dir / "failures.json"
        if not index.exists():
            atomic_write_json(
                index,
                {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "engine": "ida", "functions": []},
            )
        if not failures.exists():
            atomic_write_json(failures, {"artifact_id": artifact_id, "failures": []})
        self._write_empty_metadata_outputs(tmp_dir, artifact_id)
        self._write_manifest(**kwargs)

    def _write_manifest(
        self,
        tmp_dir: Path,
        request: IdaRequest,
        binary: Path,
        binary_sha256: str,
        artifact_id: str,
        artifact_options: IdaArtifactOptions,
        options_hash: str,
        ida_version: str,
        status: str,
        stats: ArtifactStats,
        warnings: list[str],
    ) -> None:
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "artifact_id": artifact_id,
            "engine": "ida",
            "status": status,
            "created_at": _utc_now(),
            "options_hash": options_hash,
            "input": {
                "path": str(binary),
                "sha256": binary_sha256,
                "size_bytes": binary.stat().st_size,
            },
            "environment": {
                "decomp_mcp_version": __version__,
                "ida_version": ida_version,
                "script_sha256": artifact_options.script_sha256,
            },
            "options": {
                "profile": request.profile,
                "include_autonamed": request.include_autonamed,
                "filter_regex": request.filter_regex,
                "min_function_size": request.min_function_size,
                "max_functions": request.max_functions,
                "single_file": request.single_file,
                "max_function_size": request.max_function_size,
                "run_auto_analysis": request.run_auto_analysis,
                "keep_idb": request.keep_idb,
                "total_timeout_sec": request.effective_total_timeout_sec(),
            },
            "paths": {
                "index": "index.json",
                "index_jsonl": "index.jsonl",
                "functions_dir": "functions",
                "failures": "failures.json",
                "imports": "imports.json",
                "exports": "exports.json",
                "strings": "strings.json",
                "sections": "sections.json",
                "symbols": "symbols.json",
                "logs_dir": "logs",
            },
            "stats": stats.to_dict(),
            "warnings": warnings,
        }
        if request.keep_idb and (tmp_dir / IDB_DIRNAME).exists():
            manifest["paths"]["idb_dir"] = IDB_DIRNAME
        atomic_write_json(tmp_dir / "manifest.json", manifest)

    def _prepare_artifact_dirs(self, tmp_dir: Path) -> None:
        (tmp_dir / "functions").mkdir(parents=True, exist_ok=True)
        (tmp_dir / "combined").mkdir(parents=True, exist_ok=True)
        (tmp_dir / "logs").mkdir(parents=True, exist_ok=True)
        (tmp_dir / IDB_DIRNAME).mkdir(parents=True, exist_ok=True)

    def _write_empty_metadata_outputs(self, tmp_dir: Path, artifact_id: str) -> None:
        empty_files: dict[str, Any] = {
            "index.jsonl": "",
            "imports.json": {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "imports": []},
            "exports.json": {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "exports": []},
            "strings.json": {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "strings": []},
            "sections.json": {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "sections": []},
            "symbols.json": {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "symbols": []},
        }
        for name, payload in empty_files.items():
            path = tmp_dir / name
            if path.exists():
                continue
            if isinstance(payload, str):
                path.write_text(payload, encoding="utf-8")
            else:
                atomic_write_json(path, payload)

    def _response(
        self,
        status: str,
        artifact_id: str,
        artifact_dir: Path,
        binary_sha256: str,
        cache_hit: bool,
        stats: dict[str, Any],
        warnings: list[str],
    ) -> dict[str, Any]:
        return build_response(
            engine="ida",
            status=status,
            artifact_id=artifact_id,
            artifact_dir=artifact_dir,
            base_output=self.base_output,
            binary_sha256=binary_sha256,
            cache_hit=cache_hit,
            stats=stats,
            warnings=warnings,
        )


def _ida_python() -> str:
    """Interpreter that owns the idapro wheel; often not the server's own."""
    return os.environ.get("DECOMP_MCP_IDA_PYTHON") or sys.executable


def _ida_install_dir() -> str | None:
    """Explicit install directory, or None to let idalib use its activated config."""
    configured = os.environ.get("DECOMP_MCP_IDA_INSTALL_DIR") or os.environ.get("IDADIR") or ""
    return configured.strip() or None


def _detect_ida_version(ida_python: str, ida_install_dir: str | None) -> str:
    """Probe the idalib version so it lands in the cache key and the manifest.

    Loading libidalib costs ~0.2s and no license seat, but the answer only changes
    when the interpreter or install directory does, so it is memoised.
    """
    cache_key = (ida_python, ida_install_dir or "")
    cached = _version_cache.get(cache_key)
    if cached is not None:
        return cached

    env = dict(os.environ)
    if ida_install_dir:
        env["IDADIR"] = ida_install_dir
    version = "unknown"
    try:
        completed = subprocess.run(
            [
                ida_python,
                "-c",
                "import idapro; print('.'.join(str(p) for p in idapro.get_library_version()))",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=60,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return version

    if completed.returncode == 0:
        detected = completed.stdout.strip().splitlines()
        if detected:
            version = detected[-1].strip() or version
    _version_cache[cache_key] = version
    return version


def _append_log(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)


def _execution_mode() -> str:
    return os.environ.get("DECOMP_MCP_EXECUTION_MODE", "docker-worker").strip().lower()


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
