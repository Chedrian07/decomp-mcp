"""Tests for the pure helpers in ida_scripts/decompile_artifacts.py.

The script imports IDA modules lazily, so it can be loaded and its
engine-independent logic exercised on a machine without IDA installed.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest


def _load_script() -> Any:
    path = Path("ida_scripts/decompile_artifacts.py")
    spec = importlib.util.spec_from_file_location("ida_decompile_artifacts", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = _load_script()


def _record(**overrides: Any) -> dict[str, Any]:
    base = {
        "name": "handler",
        "address": "0x00001000",
        "size": 64,
        "is_thunk": False,
        "is_external": False,
        "is_auto_named": False,
    }
    base.update(overrides)
    return base


def _skip(record: dict[str, Any], **kwargs: Any) -> str | None:
    options = {
        "pattern": None,
        "include_autonamed": True,
        "min_function_size": 0,
        "max_function_size": 0,
    }
    options.update(kwargs)
    return script._skip_reason(record, **options)


def test_skip_reasons_match_the_ghidra_vocabulary() -> None:
    assert _skip(_record(is_external=True)) == "skipped_external"
    assert _skip(_record(is_thunk=True)) == "skipped_thunk"
    assert _skip(_record(size=0)) == "skipped_zero_size"
    assert _skip(_record(is_auto_named=True), include_autonamed=False) == "skipped_autonamed"
    assert _skip(_record(size=8), min_function_size=32) == "skipped_min_size"
    assert _skip(_record(name="other"), pattern=re.compile("handler")) == "skipped_filter"
    assert _skip(_record()) is None


def test_external_wins_over_thunk_so_a_status_is_never_ambiguous() -> None:
    assert _skip(_record(is_external=True, is_thunk=True, size=0)) == "skipped_external"


def test_max_function_size_caps_hexrays_but_zero_disables_it() -> None:
    assert _skip(_record(size=5000), max_function_size=1024) == "skipped_max_func_size"
    assert _skip(_record(size=5000), max_function_size=0) is None
    assert _skip(_record(size=1024), max_function_size=1024) is None


def test_filter_regex_is_applied_after_the_cheap_structural_skips() -> None:
    # A thunk that also fails the name filter reports the structural reason, which is
    # what makes Ghidra and IDA indexes comparable.
    record = _record(name="other", is_thunk=True)
    assert _skip(record, pattern=re.compile("handler")) == "skipped_thunk"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain_name", "plain_name"),
        ("_FINI_1", "FINI_1"),
        ("Java_com_example$inner", "Java_com_example_inner"),
        ("operator()", "operator"),
        ("", "function"),
        ("///", "function"),
    ],
)
def test_sanitize_name_matches_the_ghidra_script(value: str, expected: str) -> None:
    assert script._sanitize_name(value, "function") == expected


def test_sanitize_name_is_length_capped() -> None:
    assert len(script._sanitize_name("a" * 200, "function")) == 80


def test_string_data_type_reads_the_low_byte_of_strtype() -> None:
    assert script._string_data_type(0) == "string-utf8"
    assert script._string_data_type(1) == "string-utf16"
    # IDA packs layout details into the high bytes; only the base code matters here.
    assert script._string_data_type(0x7F0001) == "string-utf16"
    assert script._string_data_type(99) == "strtype-99"


def test_function_header_names_the_engine_and_warns_about_pseudocode() -> None:
    header = script._function_header(
        {"artifact_id": "sample-0011-2233", "binary_sha256": "abc", "ida_version": "9.0.240925"},
        _record(name="main", address="0x00001200"),
    )
    assert "decomp-mcp artifact: sample-0011-2233" in header
    assert "decompiler: IDA 9.0.240925 (Hex-Rays)" in header
    assert "not original source code" in header
    assert header.startswith("/*") and header.rstrip().endswith("*/")


def test_index_jsonl_is_one_compact_record_per_line(tmp_path: Path) -> None:
    records = [_record(name="a"), _record(name="b")]
    path = tmp_path / "index.jsonl"
    script._write_index_jsonl(path, records)

    lines = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["name"] for line in lines] == ["a", "b"]


def test_index_jsonl_of_nothing_is_an_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "index.jsonl"
    script._write_index_jsonl(path, [])
    assert path.read_text(encoding="utf-8") == ""


def test_engine_result_carries_warnings_for_the_parent_runner(tmp_path: Path) -> None:
    script._write_engine_result(tmp_path, warnings=["no decompiler"], ida_version="9.0")

    payload = json.loads((tmp_path / script.ENGINE_RESULT_NAME).read_text(encoding="utf-8"))
    assert payload == {"ida_version": "9.0", "warnings": ["no decompiler"]}


def test_main_reports_usage_without_arguments() -> None:
    assert script.main(["decompile_artifacts.py"]) == 2


def test_main_reports_an_unreadable_options_file(tmp_path: Path) -> None:
    assert script.main(["decompile_artifacts.py", str(tmp_path), str(tmp_path / "nope.json")]) == 2
