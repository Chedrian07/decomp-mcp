"""Writes file-first decompilation artifacts for decomp-mcp using IDA's idalib.

This is the IDA counterpart of ``ghidra_scripts/DecompileArtifacts.java``. It always
runs in a throwaway child process, because idalib is single-threaded, holds exactly
one database per process, and occupies an IDA license seat for as long as that
database is open.

Only the standard library and IDA's own modules are imported here, so the script can
run under whichever interpreter has the ``idapro`` wheel installed -- usually not the
interpreter running the MCP server.

Usage: <python> decompile_artifacts.py <artifact_dir> <options.json>
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import traceback
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "1.0"

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_STRIP_EDGE_RE = re.compile(r"^[._-]+|[._-]+$")

# IDA placeholder names. has_dummy_name() catches most of them, but the names IDA
# synthesises for empty stubs and library thunks are "real" names as far as the
# byte flags are concerned, so they are matched by prefix as well.
_AUTO_NAME_RE = re.compile(r"^(sub|nullsub|unknown_libname|j_nullsub|loc|locret|SEH|def)_")

# Written for the parent runner, which folds it into the manifest and then removes
# it. Not part of the documented artifact layout.
ENGINE_RESULT_NAME = "engine_result.json"


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write("usage: decompile_artifacts.py <artifact_dir> <options.json>\n")
        return 2

    artifact_dir = Path(argv[1])
    try:
        options = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"could not read options: {exc}\n")
        return 2

    try:
        return _run(artifact_dir, options)
    except Exception as exc:  # noqa: BLE001 - the traceback goes to logs/ida.log
        traceback.print_exc()
        _write_engine_result(artifact_dir, warnings=[f"IDA script crashed: {exc}"])
        return 1


def _run(artifact_dir: Path, options: dict[str, Any]) -> int:
    # idapro must be imported before any other IDA module: importing it is what
    # loads and initialises libidalib.
    try:
        import idapro
    except ImportError as exc:
        _write_engine_result(
            artifact_dir,
            warnings=[
                f"idalib is unavailable to this interpreter ({sys.executable}): {exc}. "
                "Install the idapro wheel from <IDA>/idalib/python and run "
                "py-activate-idalib.py, or point DECOMP_MCP_IDA_PYTHON at an "
                "interpreter that already has it."
            ],
        )
        return 3

    ida_version = _library_version(idapro)
    binary = options["binary_path"]
    run_auto_analysis = bool(options.get("run_auto_analysis", True))

    rc = idapro.open_database(binary, run_auto_analysis)
    if rc != 0:
        _write_engine_result(
            artifact_dir,
            warnings=[
                f"IDA could not open {binary} (open_database returned {rc}). "
                "The database is always created next to the input file, so the "
                "directory must be writable."
            ],
            ida_version=ida_version,
        )
        return 4

    try:
        warnings = _write_artifacts(artifact_dir, options)
    finally:
        # save=True keeps the .i64 next to the copied input; the parent decides
        # whether to retain it in the finished artifact.
        idapro.close_database(save=bool(options.get("keep_idb", True)))

    _write_engine_result(artifact_dir, warnings=warnings, ida_version=ida_version)
    return 0


def _write_artifacts(artifact_dir: Path, options: dict[str, Any]) -> list[str]:
    artifact_id = options["artifact_id"]

    # Metadata is cheap and is written first on purpose: if the decompilation loop
    # below runs past the parent's timeout and gets killed, the strings/imports
    # triage data still survives in the artifact.
    warnings = _write_metadata(artifact_dir, artifact_id)

    records, failures, decompile_warnings = _decompile_functions(artifact_dir, options)
    warnings.extend(decompile_warnings)

    _write_json(
        artifact_dir / "index.json",
        {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, "engine": "ida", "functions": records},
    )
    _write_index_jsonl(artifact_dir / "index.jsonl", records)
    _write_json(artifact_dir / "failures.json", {"artifact_id": artifact_id, "failures": failures})
    return warnings


def _decompile_functions(
    artifact_dir: Path,
    options: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_segment
    import idautils

    warnings: list[str] = []
    decompiler_available = bool(ida_hexrays.init_hexrays_plugin())
    if not decompiler_available:
        warnings.append(
            "the Hex-Rays decompiler is not available for this architecture or license; "
            "index.json and the metadata files were still written"
        )

    pattern = re.compile(options["filter_regex"]) if options.get("filter_regex") else None
    include_autonamed = bool(options.get("include_autonamed", True))
    min_function_size = int(options.get("min_function_size") or 0)
    max_function_size = int(options.get("max_function_size") or 0)
    max_functions = options.get("max_functions")

    functions_dir = artifact_dir / "functions"
    combined_dir = artifact_dir / "combined"
    functions_dir.mkdir(parents=True, exist_ok=True)
    combined_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    combined: list[str] = []
    processed = 0

    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if func is None:
            continue
        record = _base_record(ea, func, ida_bytes, ida_funcs, ida_segment)
        records.append(record)

        if max_functions is not None and processed >= int(max_functions):
            record["status"] = "skipped_max_functions"
            continue
        processed += 1

        skip_reason = _skip_reason(
            record,
            pattern=pattern,
            include_autonamed=include_autonamed,
            min_function_size=min_function_size,
            max_function_size=max_function_size,
        )
        if skip_reason is not None:
            record["status"] = skip_reason
            continue

        if not decompiler_available:
            record["status"] = "failed"
            record["error_summary"] = "decompiler_unavailable"
            failures.append(_failure(record, "decompiler_unavailable", "Hex-Rays is not available"))
            continue

        cfunc, message = _decompile_one(ea, ida_hexrays)
        if cfunc is None:
            record["status"] = "failed"
            record["error_summary"] = "decompile_failed"
            failures.append(_failure(record, "decompile_failed", message))
            continue

        content = _function_header(options, record) + "\n" + str(cfunc)
        filename = f"{record['address'][2:]}_{_sanitize_name(record['name'], 'function')}.c"
        (functions_dir / filename).write_text(content, encoding="utf-8")
        record["status"] = "ok"
        record["file"] = f"functions/{filename}"
        if options.get("single_file"):
            combined.append(content)

    if options.get("single_file"):
        (combined_dir / "all.c").write_text("\n\n".join(combined) + ("\n\n" if combined else ""), encoding="utf-8")

    return records, failures, warnings


def _decompile_one(ea: int, ida_hexrays: Any) -> tuple[Any, str]:
    """Decompile one function, returning (cfunc_or_None, error_message)."""
    failure = ida_hexrays.hexrays_failure_t()
    try:
        cfunc = ida_hexrays.decompile(ea, failure)
    except Exception as exc:  # noqa: BLE001 - Hex-Rays raises bare exceptions
        return None, str(exc) or exc.__class__.__name__
    if cfunc is None:
        detail = (getattr(failure, "str", "") or "").strip()
        try:
            detail = detail or failure.desc()
        except Exception:  # noqa: BLE001
            pass
        errea = getattr(failure, "errea", None)
        if isinstance(errea, int) and 0 <= errea < (1 << 64) - 1:
            detail = f"{detail} at 0x{errea:08x}".strip()
        return None, detail or "the decompiler returned no result"
    return cfunc, ""


def _base_record(ea: int, func: Any, ida_bytes: Any, ida_funcs: Any, ida_segment: Any) -> dict[str, Any]:
    name = ida_funcs.get_func_name(ea) or f"sub_{ea:X}"
    segment = ida_segment.getseg(ea)
    is_external = False
    if segment is not None:
        is_external = (
            ida_segment.get_segm_class(segment) == "XTRN" or segment.type == ida_segment.SEG_XTRN
        )
    return {
        "name": name,
        "address": f"0x{ea:08x}",
        # Ghidra reports the address count of the function body; for IDA the
        # contiguous start..end span is the equivalent measure.
        "size": int(func.end_ea - func.start_ea),
        "file": None,
        "status": "pending",
        "is_auto_named": _is_auto_named(name, ea, ida_bytes),
        "is_thunk": bool(func.flags & ida_funcs.FUNC_THUNK),
        "is_external": bool(is_external),
    }


def _skip_reason(
    record: dict[str, Any],
    pattern: re.Pattern[str] | None,
    include_autonamed: bool,
    min_function_size: int,
    max_function_size: int,
) -> str | None:
    if record["is_external"]:
        return "skipped_external"
    if record["is_thunk"]:
        return "skipped_thunk"
    if record["size"] <= 0:
        return "skipped_zero_size"
    if not include_autonamed and record["is_auto_named"]:
        return "skipped_autonamed"
    if record["size"] < min_function_size:
        return "skipped_min_size"
    if max_function_size > 0 and record["size"] > max_function_size:
        # Hex-Rays runs as an uninterruptible in-process call, so an oversized
        # function is refused up front rather than risking a stall that only the
        # parent's total timeout can end.
        return "skipped_max_func_size"
    if pattern is not None and not pattern.search(record["name"]):
        return "skipped_filter"
    return None


def _is_auto_named(name: str, ea: int, ida_bytes: Any) -> bool:
    if _AUTO_NAME_RE.match(name):
        return True
    return bool(ida_bytes.has_dummy_name(ida_bytes.get_flags(ea)))


def _failure(record: dict[str, Any], reason: str, error_message: str) -> dict[str, Any]:
    return {
        "name": record["name"],
        "address": record["address"],
        "reason": reason,
        "error_message": error_message,
    }


def _function_header(options: dict[str, Any], record: dict[str, Any]) -> str:
    version = options.get("ida_version") or "unknown"
    return (
        "/*\n"
        f" * decomp-mcp artifact: {options['artifact_id']}\n"
        f" * binary_sha256: {options.get('binary_sha256', 'unknown')}\n"
        f" * function: {record['name']}\n"
        f" * address: {record['address']}\n"
        f" * decompiler: IDA {version} (Hex-Rays)\n"
        " * note: This is decompiler-generated pseudocode, not original source code.\n"
        " */\n"
    )


def _write_metadata(artifact_dir: Path, artifact_id: str) -> list[str]:
    """Write sections/symbols/imports/exports/strings, tolerating per-file failures."""
    writers = {
        "sections.json": ("sections", _collect_sections),
        "symbols.json": ("symbols", _collect_symbols),
        "imports.json": ("imports", _collect_imports),
        "exports.json": ("exports", _collect_exports),
        "strings.json": ("strings", _collect_strings),
    }
    warnings: list[str] = []
    for filename, (key, collect) in writers.items():
        try:
            values = collect()
        except Exception as exc:  # noqa: BLE001 - one bad table must not lose the rest
            warnings.append(f"could not collect {key}: {exc}")
            values = []
        _write_json(
            artifact_dir / filename,
            {"schema_version": SCHEMA_VERSION, "artifact_id": artifact_id, key: values},
        )
    return warnings


def _collect_sections() -> list[dict[str, Any]]:
    import ida_bytes
    import ida_segment
    import idautils

    sections = []
    for start in idautils.Segments():
        segment = ida_segment.getseg(start)
        if segment is None:
            continue
        sections.append(
            {
                "name": ida_segment.get_segm_name(segment) or "",
                "start": f"0x{segment.start_ea:08x}",
                # Ghidra reports an inclusive end address; IDA's end_ea is exclusive.
                "end": f"0x{max(segment.start_ea, segment.end_ea - 1):08x}",
                "size": int(segment.end_ea - segment.start_ea),
                "is_read": bool(segment.perm & ida_segment.SEGPERM_READ),
                "is_write": bool(segment.perm & ida_segment.SEGPERM_WRITE),
                "is_execute": bool(segment.perm & ida_segment.SEGPERM_EXEC),
                "is_initialized": bool(ida_bytes.is_loaded(segment.start_ea)),
                "class": ida_segment.get_segm_class(segment) or "",
            }
        )
    return sections


def _collect_symbols() -> list[dict[str, Any]]:
    import ida_segment
    import idautils

    symbols = []
    for ea, name in idautils.Names():
        segment = ida_segment.getseg(ea)
        segment_class = ida_segment.get_segm_class(segment) if segment is not None else ""
        symbols.append(
            {
                "name": name,
                "address": f"0x{ea:08x}",
                "type": "Function" if _is_function(ea) else "Label",
                "source": "IDA",
                "namespace": ida_segment.get_segm_name(segment) if segment is not None else "",
                "is_external": segment_class == "XTRN",
                "is_primary": True,
            }
        )
    return symbols


def _collect_imports() -> list[dict[str, Any]]:
    import ida_nalt

    imports: list[dict[str, Any]] = []
    for index in range(ida_nalt.get_import_module_qty()):
        module = ida_nalt.get_import_module_name(index) or ""

        def collect(ea: int, name: str, ordinal: int, module: str = module) -> bool:
            imports.append(
                {
                    "name": name or f"ordinal_{ordinal}",
                    "address": f"0x{ea:08x}",
                    "type": "Function",
                    "source": "IMPORTED",
                    "namespace": module,
                    "ordinal": int(ordinal),
                    "is_external": True,
                    "is_primary": True,
                }
            )
            return True

        ida_nalt.enum_import_names(index, collect)
    return imports


def _collect_exports() -> list[dict[str, Any]]:
    import idautils

    exports = []
    for _index, ordinal, ea, name in idautils.Entries():
        exports.append(
            {
                "name": name or f"ordinal_{ordinal}",
                "address": f"0x{ea:08x}",
                "type": "Function" if _is_function(ea) else "Label",
                "source": "EXPORTED",
                "namespace": "Global",
                "ordinal": int(ordinal),
                "is_external": False,
                "is_primary": True,
            }
        )
    return exports


def _collect_strings() -> list[dict[str, Any]]:
    import idautils

    strings = []
    for item in idautils.Strings():
        try:
            value = str(item)
        except Exception:  # noqa: BLE001 - undecodable blobs are skipped, not fatal
            continue
        strings.append(
            {
                "address": f"0x{item.ea:08x}",
                "length": int(item.length),
                "data_type": _string_data_type(int(item.strtype)),
                "value": value,
            }
        )
    return strings


def _string_data_type(strtype: int) -> str:
    # The low byte holds the base string type code; the rest encodes layout details.
    return {0: "string-utf8", 1: "string-utf16", 2: "string-utf32"}.get(strtype & 0xFF, f"strtype-{strtype}")


def _is_function(ea: int) -> bool:
    import ida_funcs

    return ida_funcs.get_func(ea) is not None


def _sanitize_name(value: str | None, fallback: str) -> str:
    sanitized = _SAFE_NAME_RE.sub("_", value or fallback)
    sanitized = _STRIP_EDGE_RE.sub("", sanitized)
    if not sanitized.strip():
        sanitized = fallback
    return sanitized[:80]


def _write_index_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    lines = [json.dumps(record, sort_keys=False) for record in records]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _write_engine_result(artifact_dir: Path, warnings: list[str], ida_version: str = "unknown") -> None:
    try:
        artifact_dir.mkdir(parents=True, exist_ok=True)
        _write_json(
            artifact_dir / ENGINE_RESULT_NAME,
            {"ida_version": ida_version, "warnings": warnings},
        )
    except OSError as exc:
        sys.stderr.write(f"could not write {ENGINE_RESULT_NAME}: {exc}\n")


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=False)
        handle.write("\n")
    tmp.replace(path)


def _library_version(idapro: Any) -> str:
    try:
        return ".".join(str(part) for part in idapro.get_library_version())
    except Exception:  # noqa: BLE001
        return "unknown"


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
