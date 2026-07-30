from __future__ import annotations

import anyio
import pytest

from decomp_mcp import server


def test_ctx_excluded_from_tool_input_schemas() -> None:
    tools = anyio.run(server.mcp.list_tools)
    by_name = {t.name: t for t in tools}

    for name in ("decompile_binary", "decompile_apk", "decompile_ida"):
        props = by_name[name].inputSchema.get("properties", {})
        assert "ctx" not in props, f"{name} leaked the injected ctx param into its schema"

    assert "binary_path" in by_name["decompile_binary"].inputSchema.get("properties", {})
    assert "apk_path" in by_name["decompile_apk"].inputSchema.get("properties", {})

    ida_props = by_name["decompile_ida"].inputSchema.get("properties", {})
    assert "binary_path" in ida_props
    # IDA-only knobs, and no Ghidra-only per-function timeout that IDA cannot honour.
    assert {"max_function_size", "run_auto_analysis", "keep_idb"} <= set(ida_props)
    assert "function_timeout_sec" not in ida_props


def test_safe_progress_without_ctx_is_noop() -> None:
    # No client context => nothing to report, and it must not raise.
    anyio.run(server._safe_progress, None, 1.0, 10.0, "msg")


class _RaisingCtx:
    async def report_progress(self, progress: float, total: float, message: str) -> None:
        raise RuntimeError("Context is not available / no progress token")


def test_safe_progress_swallows_report_errors() -> None:
    # A client that sent no progress token must never break the tool call.
    anyio.run(server._safe_progress, _RaisingCtx(), 1.0, 10.0, "msg")


def test_with_heartbeat_runs_blocking_fn_and_returns_result() -> None:
    def fn() -> dict[str, int | str]:
        return {"status": "ok", "value": 42}

    result = anyio.run(server._with_heartbeat, None, "decompile_binary", 5, fn)
    assert result == {"status": "ok", "value": 42}


def test_with_heartbeat_surfaces_real_exception_not_exception_group() -> None:
    # A bad-path error raised by the runner must reach the caller with its real
    # message, not wrapped as an opaque "unhandled errors in a TaskGroup".
    def fn() -> dict[str, str]:
        raise ValueError("binary_path must resolve under one of: /allowed")

    with pytest.raises(ValueError, match="binary_path must resolve under"):
        anyio.run(server._with_heartbeat, None, "decompile_binary", 5, fn)
