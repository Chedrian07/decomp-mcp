# Troubleshooting

## No artifact is created

Check `logs/runner.log` and the engine log (`logs/ghidra.log`, `logs/jadx.log`, or `logs/ida.log`) inside the artifact directory, or failed artifact directory.

In `docker-worker` mode, first check that:

- Docker is running.
- `DECOMP_MCP_DOCKER_IMAGE` exists locally.
- `binary_path` is under `DECOMP_MCP_ALLOWED_INPUT_ROOTS`.
- `DECOMP_MCP_HOST_OUTPUT_ROOT` is writable by Docker.

## Cache did not hit

Cache keys include the binary SHA256, engine version, decomp-mcp version, script SHA256, and selected options.

For `decompile_ida`, `keep_idb` is deliberately excluded from the key, so flipping it alone reuses the cached artifact. Use `force=true` to rebuild with or without the database.

## `decompile_ida` warns that idalib is unavailable

The warning names the interpreter that failed to `import idapro`. Fix it in this order:

1. Install the wheel: `pip install <IDA>/idalib/python/idapro*.whl`.
2. Activate it: `python <IDA>/py-activate-idalib.py`. This writes the install path into `~/.idapro/ida-config.json`.
3. Point the server at that interpreter: `DECOMP_MCP_IDA_PYTHON=/path/to/python`. The default is the interpreter running the MCP server, which usually is not the one holding the wheel.

To confirm the setup outside `decomp-mcp`:

```bash
"$DECOMP_MCP_IDA_PYTHON" -c "import idapro; print(idapro.get_ida_install_dir(), idapro.get_library_version())"
```

`IDADIR` overrides the config file; `DECOMP_MCP_IDA_INSTALL_DIR` is exported to the child process as `IDADIR`. idalib needs IDA 9.0 or newer — earlier versions have no idalib at all.

## `decompile_ida` produced no pseudocode

If `warnings` says the Hex-Rays decompiler is unavailable, the license does not cover the target architecture (an x86-only decompiler license cannot decompile the ARM64 code in an Android `.so`, for example). `index.json` and the metadata files are still written, so strings/imports/symbols triage works; the pseudocode does not.

## `decompile_ida` says IDA could not open the input

IDA always creates its database next to the file it opens, so the runner copies the input into the artifact's `idb/` directory first. This error means that directory was not writable — check the permissions on `DECOMP_MCP_HOST_OUTPUT_ROOT`.

## `decompile_ida` runs feel serialized

They are. idalib is single-threaded, holds one database per process, and occupies a license seat while that database is open, so the runner takes a global lock (`.locks/ida-engine.lock` under the artifact root) around each IDA subprocess. Concurrent `decompile_binary`/`decompile_apk` calls are unaffected.

## MCP client breaks

Make sure nothing writes diagnostic text to stdout. Runner and Ghidra logs are written to files or stderr.

## Docker build is slow on Apple Silicon

Build and run with `--platform linux/amd64`. The Ghidra release used by this project includes the native decompiler executable for Linux x86_64.

## Host path is rejected

In `docker-worker` mode, absolute host paths are accepted only if they resolve under one of the comma-separated `DECOMP_MCP_ALLOWED_INPUT_ROOTS`. Symlinks are resolved before this check.

## Client cannot read returned files

Claude Code, OpenCode, Codex, and similar coding agents should read returned host paths directly. General chat clients may need their own restricted filesystem bridge, but that bridge is not part of the standard `decomp-mcp` deployment.
