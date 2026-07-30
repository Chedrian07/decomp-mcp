"""Single source of truth for the MCP tool response contract.

The MCP response is the *only* interface the calling agent sees: it never
contains decompiled source bodies, just enough to let the agent read the right
files next. Everything an agent needs to act on lives at the top level; the
container-internal paths that are meaningless on the host are quarantined under
``debug``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


# Function names that are almost always the right place to start reading.
_ENTRYPOINT_NAMES = {
    "main",
    "wmain",
    "_start",
    "start",
    "entry",
    "WinMain",
    "wWinMain",
    "DllMain",
    "DllEntryPoint",
    "_main",
}

# Class name markers that usually indicate an app entry point in Android/Java.
_JADX_ENTRY_MARKERS = ("Main", "Activity", "Application", "Service", "Launcher")

_MAX_HIGHLIGHTS = 8


def build_response(
    *,
    engine: str,
    status: str,
    artifact_id: str | None,
    artifact_dir: Path,
    base_output: Path,
    binary_sha256: str,
    cache_hit: bool,
    stats: dict[str, Any],
    warnings: list[str],
) -> dict[str, Any]:
    """Build the standard tool response.

    ``artifact_dir`` is the real filesystem path where the artifact was written
    (a container/local path). Top-level path fields are remapped to the host so
    the calling agent can read them directly; ``debug`` keeps the raw
    container paths for troubleshooting.
    """
    host_dir = host_mapped_path(artifact_dir, base_output)
    return {
        "status": status,
        "engine": engine,
        "cache_hit": cache_hit,
        "artifact_id": artifact_id,
        "artifact_dir": str(host_dir),
        "manifest_path": str(host_dir / "manifest.json"),
        "index_path": str(host_dir / "index.json"),
        "binary_sha256": binary_sha256,
        "stats": stats,
        "warnings": warnings,
        "next_steps": next_steps_for(engine, status, warnings),
        "highlights": highlights_for(engine, artifact_dir),
        "debug": {
            "container_artifact_dir": str(artifact_dir),
            "container_manifest_path": str(artifact_dir / "manifest.json"),
            "container_index_path": str(artifact_dir / "index.json"),
        },
    }


def host_mapped_path(path: Path, container_output_root: Path) -> Path:
    """Rewrite an in-container path to the host output root when configured."""
    host_root = os.environ.get("DECOMP_MCP_HOST_OUTPUT_ROOT")
    if not host_root:
        return path
    try:
        relative = path.resolve().relative_to(container_output_root.resolve())
    except ValueError:
        return path
    return Path(host_root) / relative


def next_steps_for(engine: str, status: str, warnings: list[str]) -> list[str]:
    """Actionable guidance the agent should follow given the outcome."""
    unit = "classes" if engine == "jadx" else "functions"
    source_glob = "sources/**/*.java" if engine == "jadx" else "functions/*.c"

    if status in {"ok", "partial"}:
        steps = [
            f"Full source is NOT in this response. Read index_path to list all {unit}, "
            f"then open only the {source_glob} files you actually need.",
            "Use the highlights field as a starting point for likely-interesting entry points.",
        ]
        if status == "partial":
            if engine == "jadx":
                steps.append(
                    "Some classes had decompile failures; see failures.json under artifact_dir. "
                    "Set show_bad_code=true to emit the partial method bodies (a larger timeout "
                    "will not fix logical decompile failures)."
                )
            elif engine == "ida":
                steps.append(
                    "Some functions failed to decompile; see failures.json under artifact_dir. "
                    "Hex-Rays failures are usually structural rather than timeouts, so try the "
                    "other native engine (decompile_binary) on those addresses instead."
                )
            else:
                steps.append(
                    "Some functions failed to decompile; see failures.json under artifact_dir. "
                    "To recover more, retry with profile='deep' or a larger function_timeout_sec."
                )
        return steps

    # status == "failed"
    if any("timed out" in (warning or "").lower() for warning in warnings):
        if engine == "jadx":
            scope = "classes_filter/max_classes"
        elif engine == "ida":
            scope = "filter_regex/max_functions/max_function_size"
        else:
            scope = "filter_regex/max_functions"
        return [
            "Decompilation timed out. Retry with profile='deep' or a larger total_timeout_sec, "
            f"or narrow scope with {scope}.",
            "Inspect logs/ under artifact_dir for where it stalled.",
        ]
    return [
        "Decompilation failed. Inspect the warnings field and logs/ under artifact_dir "
        "for the cause, then retry with force=true after addressing it.",
    ]


def highlights_for(engine: str, artifact_dir: Path) -> list[dict[str, Any]]:
    """Best-effort list of entry-point candidates to read first.

    Never raises: a missing or malformed index simply yields no highlights.
    """
    try:
        if engine == "jadx":
            return _jadx_highlights(artifact_dir)
        # Ghidra and IDA share the function-based index shape.
        return _native_highlights(artifact_dir)
    except Exception:
        return []


def _native_highlights(artifact_dir: Path) -> list[dict[str, Any]]:
    index = _read_index(artifact_dir)
    functions = index.get("functions", []) if isinstance(index, dict) else []
    candidates = [
        fn
        for fn in functions
        if isinstance(fn, dict)
        and fn.get("status") == "ok"
        and fn.get("file")
        and not fn.get("is_external")
        and not fn.get("is_thunk")
    ]

    def rank(fn: dict[str, Any]) -> tuple[int, int]:
        name = fn.get("name", "")
        if name in _ENTRYPOINT_NAMES:
            tier = 0
        elif not fn.get("is_auto_named"):
            tier = 1
        else:
            tier = 2
        return (tier, -int(fn.get("size") or 0))

    candidates.sort(key=rank)
    return [
        {"name": fn.get("name"), "address": fn.get("address"), "file": fn.get("file")}
        for fn in candidates[:_MAX_HIGHLIGHTS]
    ]


def _jadx_highlights(artifact_dir: Path) -> list[dict[str, Any]]:
    index = _read_index(artifact_dir)
    classes = index.get("classes", []) if isinstance(index, dict) else []
    candidates = [
        cls
        for cls in classes
        if isinstance(cls, dict)
        and cls.get("status") == "ok"
        and cls.get("file")
        and not cls.get("is_inner")
        and not cls.get("is_anonymous")
    ]

    def rank(cls: dict[str, Any]) -> tuple[int, int]:
        name = cls.get("name", "")
        marked = any(marker in name for marker in _JADX_ENTRY_MARKERS)
        tier = 0 if marked else 1
        return (tier, -int(cls.get("size_bytes") or 0))

    candidates.sort(key=rank)
    return [
        {"name": cls.get("name"), "package": cls.get("package"), "file": cls.get("file")}
        for cls in candidates[:_MAX_HIGHLIGHTS]
    ]


def _read_index(artifact_dir: Path) -> dict[str, Any]:
    path = artifact_dir / "index.json"
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else {}
