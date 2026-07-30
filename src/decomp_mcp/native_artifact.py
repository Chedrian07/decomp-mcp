"""Shared reading of native-binary artifacts (Ghidra and IDA).

Both native engines write the same artifact layout -- ``index.json`` with a
``functions`` array plus the imports/exports/strings/sections/symbols metadata files
-- so the stats and status derived from a finished artifact directory are engine
independent. jadx has its own class-based shape and does not use this module.
"""

from __future__ import annotations

import json
from pathlib import Path

from .cache import read_json
from .models import ArtifactStats


def stats_from_artifact_dir(artifact_dir: Path, duration_sec: float) -> ArtifactStats:
    index_path = artifact_dir / "index.json"
    try:
        index = read_json(index_path)
    except (OSError, json.JSONDecodeError):
        return ArtifactStats(duration_sec=duration_sec)

    functions = index.get("functions", [])
    ok = 0
    failed = 0
    skipped = 0
    for function in functions:
        status = function.get("status")
        if status == "ok":
            ok += 1
        elif status == "failed":
            failed += 1
        elif isinstance(status, str) and status.startswith("skipped"):
            skipped += 1
    return ArtifactStats(
        functions_total=len(functions),
        decompiled_ok=ok,
        failed=failed,
        skipped=skipped,
        imports_total=count_json_array(artifact_dir / "imports.json", "imports"),
        exports_total=count_json_array(artifact_dir / "exports.json", "exports"),
        strings_total=count_json_array(artifact_dir / "strings.json", "strings"),
        sections_total=count_json_array(artifact_dir / "sections.json", "sections"),
        symbols_total=count_json_array(artifact_dir / "symbols.json", "symbols"),
        duration_sec=duration_sec,
    )


def count_json_array(path: Path, key: str) -> int:
    try:
        value = read_json(path).get(key, [])
    except (OSError, json.JSONDecodeError):
        return 0
    return len(value) if isinstance(value, list) else 0


def status_from_stats(stats: ArtifactStats, returncode: int, warnings: list[str]) -> str:
    if returncode != 0:
        return "failed"
    if stats.failed > 0:
        return "partial"
    if any("did not produce index.json" in warning for warning in warnings):
        return "failed"
    return "ok"
