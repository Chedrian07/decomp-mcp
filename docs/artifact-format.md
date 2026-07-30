# Artifact Format

This describes the native-binary artifact, which the Ghidra and IDA engines both write. See `docs/jadx-artifact-format.md` for the class-based jadx shape.

Artifacts are written under the active output root:

- docker-worker mode: `<DECOMP_MCP_HOST_OUTPUT_ROOT>/artifacts/<artifact_id>`
- container-server mode: `/output/artifacts/<artifact_id>`
- local Ghidra mode: `<DECOMP_MCP_OUTPUT_ROOT>/artifacts/<artifact_id>`

The IDA engine always runs on the host and writes into the same artifact root the active mode selects, so all three engines share one cache root.

Required files:

- `manifest.json`: stable top-level metadata and stats
- `index.json`: function list and per-function file paths
- `index.jsonl`: newline-delimited function records for streaming-friendly readers
- `failures.json`: failed decompilations
- `functions/*.c`: one C-like pseudocode file per successful function
- `imports.json`: external/imported symbols inferred from Ghidra symbols
- `exports.json`: primary non-external function/label symbols
- `strings.json`: defined string data values
- `sections.json`: memory blocks with permissions and size
- `symbols.json`: Ghidra symbol table summary
- `logs/runner.log`: Python runner log
- `logs/ghidra.log` (Ghidra) or `logs/ida.log` (IDA): engine stdout/stderr

`combined/all.c` exists only when `single_file=true`.

Metadata files are intentionally shallow. They help triage a binary without turning this project into a broad Ghidra or IDA analysis API.

## Engine Differences

The file layout, the `index.json` field set, and the `status` vocabulary (`ok`, `failed`, `skipped_external`, `skipped_thunk`, `skipped_zero_size`, `skipped_autonamed`, `skipped_min_size`, `skipped_filter`, `skipped_max_functions`) are shared, so a reader written for one engine works for the other. What differs:

- **Addresses.** The engines pick different image bases for position-independent binaries — a shared library function at `0x00100748` in a Ghidra artifact can be `0x00000748` in the IDA artifact for the same input. Match functions across engines by name.
- **`size`.** Ghidra reports the number of addresses in the function body; IDA reports the contiguous `end_ea - start_ea` span.
- **Auto-named functions.** `FUN_*`/`sub_*` for Ghidra, `sub_*`/`nullsub_*`/`unknown_libname_*` and anything IDA flags as a dummy name for IDA.
- **`skipped_max_func_size`.** IDA only. Hex-Rays runs as an uninterruptible in-process call, so oversized functions are refused up front instead of risking a stall; Ghidra uses a real per-function timeout instead.
- **`idb/<name>.i64`.** IDA only, present when `keep_idb=true`. The packed database after analysis, reopenable in the IDA GUI or an idalib MCP server.
- **`engine` key in `index.json`.** Present for IDA and jadx artifacts, absent from Ghidra ones. `manifest.json` carries `engine` for IDA and jadx too; for Ghidra artifacts the engine is implied.

## Tool Response vs. Artifact Files

The MCP tool response is separate from these on-disk files and never includes source bodies. It carries `status`, `cache_hit`, `engine`, `artifact_dir`/`manifest_path`/`index_path` (host paths), `highlights` (entry-point candidates), `next_steps` (guidance), `stats`, `warnings`, and a `debug` object holding in-container paths. Read `index_path` first, then open only the per-function/per-class files you need. See the README "Response Shape" section.
