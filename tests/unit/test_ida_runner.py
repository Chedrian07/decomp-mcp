from __future__ import annotations

import json
import sys
from pathlib import Path

from decomp_mcp.ida_runner import IdaRunner
from decomp_mcp.models import IdaRequest


def test_ida_runner_creates_artifact_and_caches(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    _write_fake_ida(tmp_path, monkeypatch)

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    first = runner.decompile(_request())
    second = runner.decompile(_request())

    artifact_dir = Path(first["artifact_dir"])
    assert first["status"] == "ok"
    assert first["engine"] == "ida"
    assert first["cache_hit"] is False
    for name in (
        "manifest.json",
        "index.json",
        "index.jsonl",
        "failures.json",
        "imports.json",
        "exports.json",
        "strings.json",
        "sections.json",
        "symbols.json",
    ):
        assert (artifact_dir / name).exists(), name
    assert (artifact_dir / "functions" / "00001200_main.c").exists()

    # engine_result.json is a worker detail and must not survive into the artifact,
    # but its warnings must reach the caller.
    assert not (artifact_dir / "engine_result.json").exists()
    assert "two functions were boring" in first["warnings"]

    manifest = json.loads((artifact_dir / "manifest.json").read_text())
    assert manifest["engine"] == "ida"
    assert manifest["status"] == "ok"
    assert manifest["environment"]["ida_version"] == "9.0.240925"
    assert manifest["options"]["run_auto_analysis"] is True
    assert manifest["paths"]["idb_dir"] == "idb"

    index = json.loads((artifact_dir / "index.json").read_text())
    assert index["engine"] == "ida"
    assert [item["name"] for item in index["functions"]] == ["main", "sub_1300"]
    assert first["stats"]["functions_total"] == 2
    assert first["stats"]["decompiled_ok"] == 2
    assert first["stats"]["strings_total"] == 1
    assert first["highlights"][0]["name"] == "main"

    # The input copy IDA needs is transient; only the database is retained.
    assert (artifact_dir / "idb" / "hello.i64").exists()
    assert not (artifact_dir / "idb" / "hello").exists()

    assert second["cache_hit"] is True
    assert second["status"] == "ok"


def test_ida_runner_drops_database_when_keep_idb_false(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    _write_fake_ida(tmp_path, monkeypatch)

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    result = runner.decompile(_request(keep_idb=False))

    artifact_dir = Path(result["artifact_dir"])
    assert result["status"] == "ok"
    assert not (artifact_dir / "idb").exists()
    manifest = json.loads((artifact_dir / "manifest.json").read_text())
    assert "idb_dir" not in manifest["paths"]


def test_ida_runner_marks_partial_when_a_function_fails(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    _write_fake_ida(tmp_path, monkeypatch, fail_second=True)

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    result = runner.decompile(_request())

    artifact_dir = Path(result["artifact_dir"])
    assert result["status"] == "partial"
    assert result["stats"]["failed"] == 1
    failures = json.loads((artifact_dir / "failures.json").read_text())
    assert failures["failures"][0]["reason"] == "decompile_failed"
    assert any("failed to decompile" in warning for warning in result["warnings"])


def test_ida_runner_surfaces_missing_idalib(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    _write_fake_ida(tmp_path, monkeypatch, exit_code=3, no_artifacts=True)

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    result = runner.decompile(_request())

    assert result["status"] == "failed"
    assert any("idalib is unavailable" in warning for warning in result["warnings"])
    assert Path(result["manifest_path"]).exists()
    index = json.loads(Path(result["index_path"]).read_text())
    assert index["functions"] == []


def test_ida_runner_fails_clearly_when_interpreter_is_missing(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    _write_fake_ida(tmp_path, monkeypatch)
    monkeypatch.setenv("DECOMP_MCP_IDA_PYTHON", str(tmp_path / "no-such-python"))

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    result = runner.decompile(_request())

    assert result["status"] == "failed"
    assert "IDA interpreter not found" in result["warnings"][0]
    assert Path(result["manifest_path"]).exists()


def test_ida_runner_maps_response_to_host_output_root(tmp_path: Path, monkeypatch) -> None:
    roots = _make_roots(tmp_path)
    host_output = tmp_path / "host-output"
    host_output.mkdir()
    _write_fake_ida(tmp_path, monkeypatch)
    monkeypatch.setenv("DECOMP_MCP_HOST_OUTPUT_ROOT", str(host_output))

    runner = IdaRunner(input_roots=[roots["input"]], base_output=roots["output"])
    result = runner.decompile(_request())

    assert result["artifact_dir"].startswith(str(host_output))
    assert result["debug"]["container_artifact_dir"].startswith(str(roots["output"]))


def test_for_execution_mode_uses_host_roots_in_docker_worker_mode(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DECOMP_MCP_EXECUTION_MODE", "docker-worker")
    monkeypatch.setenv("DECOMP_MCP_ALLOWED_INPUT_ROOTS", str(tmp_path / "in"))
    monkeypatch.setenv("DECOMP_MCP_HOST_OUTPUT_ROOT", str(tmp_path / "out"))
    (tmp_path / "in").mkdir()
    (tmp_path / "out").mkdir()

    runner = IdaRunner.for_execution_mode()

    assert runner.input_roots == [(tmp_path / "in").resolve()]
    assert runner.base_output == (tmp_path / "out").resolve()


def _request(**overrides) -> IdaRequest:
    base = {
        "binary_path": "hello",
        "total_timeout_sec": 60,
    }
    base.update(overrides)
    return IdaRequest(**base)


def _make_roots(tmp_path: Path) -> dict[str, Path]:
    input_root = tmp_path / "input"
    output_root = tmp_path / "output"
    input_root.mkdir()
    output_root.mkdir()
    (input_root / "hello").write_bytes(b"\x7fELF fake binary")
    return {"input": input_root, "output": output_root}


def _write_fake_ida(
    tmp_path: Path,
    monkeypatch,
    fail_second: bool = False,
    exit_code: int = 0,
    no_artifacts: bool = False,
) -> None:
    """Stand in for the interpreter that owns idalib.

    It answers the version probe, then writes the artifact files the real
    ida_scripts/decompile_artifacts.py would write.
    """
    script_dir = tmp_path / "ida_scripts"
    script_dir.mkdir()
    (script_dir / "decompile_artifacts.py").write_text("# replaced by the fake\n", encoding="utf-8")

    fake = tmp_path / "fake_ida_python.py"
    fake.write_text(
        f"""#!/usr/bin/env python3
import json
import pathlib
import sys

argv = sys.argv[1:]
if "-c" in argv:
    print("9.0.240925")
    raise SystemExit(0)

artifact_dir = pathlib.Path(argv[1])
options = json.loads(pathlib.Path(argv[2]).read_text())
artifact_id = options["artifact_id"]

# The real script opens options["binary_path"], which leaves the database beside it.
binary = pathlib.Path(options["binary_path"])
assert binary.exists(), binary
if options["keep_idb"]:
    binary.with_suffix(".i64").write_bytes(b"IDA1 fake database")

if {no_artifacts!r}:
    # Mirrors the real script's early exit when it cannot import idapro at all.
    (artifact_dir / "engine_result.json").write_text(
        json.dumps({{"warnings": ["idalib is unavailable to this interpreter: no module idapro"]}})
    )
    raise SystemExit({exit_code})

engine_result = {{"ida_version": "9.0.240925", "warnings": ["two functions were boring"]}}
(artifact_dir / "engine_result.json").write_text(json.dumps(engine_result))

functions = [
    {{
        "name": "main",
        "address": "0x00001200",
        "size": 96,
        "file": "functions/00001200_main.c",
        "status": "ok",
        "is_auto_named": False,
        "is_thunk": False,
        "is_external": False,
    }},
    {{
        "name": "sub_1300",
        "address": "0x00001300",
        "size": 32,
        "file": "functions/00001300_sub_1300.c",
        "status": "ok",
        "is_auto_named": True,
        "is_thunk": False,
        "is_external": False,
    }},
]
failures = []
if {fail_second!r}:
    functions[1]["status"] = "failed"
    functions[1]["file"] = None
    functions[1]["error_summary"] = "decompile_failed"
    failures.append(
        {{
            "name": "sub_1300",
            "address": "0x00001300",
            "reason": "decompile_failed",
            "error_message": "call analysis failed at 0x1310",
        }}
    )

functions_dir = artifact_dir / "functions"
functions_dir.mkdir(parents=True, exist_ok=True)
for record in functions:
    if record["file"]:
        (artifact_dir / record["file"]).write_text("int " + record["name"] + "(void) {{ return 0; }}\\n")

(artifact_dir / "index.json").write_text(
    json.dumps(
        {{
            "schema_version": "1.0",
            "artifact_id": artifact_id,
            "engine": "ida",
            "functions": functions,
        }}
    )
)
(artifact_dir / "index.jsonl").write_text("".join(json.dumps(r) + "\\n" for r in functions))
(artifact_dir / "failures.json").write_text(
    json.dumps({{"artifact_id": artifact_id, "failures": failures}})
)
for name, key, values in [
    ("imports.json", "imports", [{{"name": "puts"}}]),
    ("exports.json", "exports", []),
    ("strings.json", "strings", [{{"address": "0x2000", "value": "hi"}}]),
    ("sections.json", "sections", [{{"name": ".text"}}]),
    ("symbols.json", "symbols", [{{"name": "main"}}]),
]:
    (artifact_dir / name).write_text(
        json.dumps({{"schema_version": "1.0", "artifact_id": artifact_id, key: values}})
    )

raise SystemExit({exit_code})
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    launcher = tmp_path / "fake-ida-python"
    launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)

    monkeypatch.setenv("DECOMP_MCP_IDA_PYTHON", str(launcher))
    monkeypatch.setenv("DECOMP_MCP_IDA_SCRIPT_DIR", str(script_dir))
