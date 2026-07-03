from __future__ import annotations

import json
from pathlib import Path

from decomp_mcp.response import (
    build_response,
    highlights_for,
    host_mapped_path,
    next_steps_for,
)


def _write_ghidra_index(artifact_dir: Path) -> None:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "index.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "artifact_id": "x",
                "functions": [
                    {
                        "name": "helper",
                        "address": "0x1000",
                        "size": 200,
                        "file": "functions/1000_helper.c",
                        "status": "ok",
                        "is_auto_named": False,
                        "is_thunk": False,
                        "is_external": False,
                    },
                    {
                        "name": "main",
                        "address": "0x1200",
                        "size": 50,
                        "file": "functions/1200_main.c",
                        "status": "ok",
                        "is_auto_named": False,
                        "is_thunk": False,
                        "is_external": False,
                    },
                    {
                        "name": "puts",
                        "address": "0x2000",
                        "size": 10,
                        "file": None,
                        "status": "skipped_external",
                        "is_auto_named": False,
                        "is_thunk": True,
                        "is_external": True,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )


def test_ghidra_highlights_rank_entrypoint_first_and_exclude_thunks(tmp_path: Path) -> None:
    _write_ghidra_index(tmp_path)

    highlights = highlights_for("ghidra", tmp_path)

    names = [h["name"] for h in highlights]
    assert names[0] == "main"  # entry point ranked ahead of the larger helper
    assert "puts" not in names  # external thunk excluded


def test_jadx_highlights_rank_activity_first(tmp_path: Path) -> None:
    (tmp_path / "index.json").write_text(
        json.dumps(
            {
                "engine": "jadx",
                "classes": [
                    {
                        "name": "Utils",
                        "package": "com.x",
                        "file": "sources/com/x/Utils.java",
                        "size_bytes": 900,
                        "status": "ok",
                        "is_inner": False,
                        "is_anonymous": False,
                    },
                    {
                        "name": "MainActivity",
                        "package": "com.x",
                        "file": "sources/com/x/MainActivity.java",
                        "size_bytes": 100,
                        "status": "ok",
                        "is_inner": False,
                        "is_anonymous": False,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    highlights = highlights_for("jadx", tmp_path)

    assert highlights[0]["name"] == "MainActivity"


def test_highlights_missing_index_never_raises(tmp_path: Path) -> None:
    assert highlights_for("ghidra", tmp_path) == []
    assert highlights_for("jadx", tmp_path) == []


def test_next_steps_timeout_failure_suggests_retry() -> None:
    steps = next_steps_for("ghidra", "failed", ["Ghidra timed out after 300 seconds"])
    joined = " ".join(steps).lower()
    assert "timed out" in joined
    assert "total_timeout_sec" in joined


def test_next_steps_partial_points_to_failures() -> None:
    steps = next_steps_for("jadx", "partial", [])
    assert any("failures.json" in step for step in steps)


def test_build_response_quarantines_container_paths_and_maps_host(tmp_path: Path, monkeypatch) -> None:
    output_root = tmp_path / "output"
    host_root = tmp_path / "host"
    artifact_dir = output_root / "artifacts" / "abc"
    artifact_dir.mkdir(parents=True)
    monkeypatch.setenv("DECOMP_MCP_HOST_OUTPUT_ROOT", str(host_root))

    response = build_response(
        engine="ghidra",
        status="ok",
        artifact_id="abc",
        artifact_dir=artifact_dir,
        base_output=output_root,
        binary_sha256="deadbeef",
        cache_hit=False,
        stats={"functions_total": 1},
        warnings=[],
    )

    assert response["artifact_dir"].startswith(str(host_root))
    assert response["manifest_path"].startswith(str(host_root))
    assert response["debug"]["container_artifact_dir"] == str(artifact_dir)
    assert "container_artifact_dir" not in response  # not leaked at top level
    assert response["engine"] == "ghidra"
    assert response["next_steps"]


def test_host_mapped_path_without_env_is_identity(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("DECOMP_MCP_HOST_OUTPUT_ROOT", raising=False)
    path = tmp_path / "output" / "artifacts" / "abc"
    assert host_mapped_path(path, tmp_path / "output") == path
