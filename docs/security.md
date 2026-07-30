# Security

`decomp-mcp` is deployed as one MCP server. The recommended coding-agent deployment runs that server on the host and starts a short-lived Docker worker for Ghidra.

## Docker Worker Mode

- `binary_path` must resolve under one of `DECOMP_MCP_ALLOWED_INPUT_ROOTS`.
- The Docker worker mounts the binary's parent directory as `/input:ro`.
- The Docker worker mounts `DECOMP_MCP_HOST_OUTPUT_ROOT` as `/output:rw`.
- The worker is started with `--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, pids, memory, and CPU limits.
- The server never executes the input binary.
- Returned paths are host-visible artifact paths so Claude Code/OpenCode can read them directly.

## Container Server Mode

- `binary_path` must resolve under `/input`.
- `/input` should be mounted read-only.
- Results are written only under `/output/artifacts`.
- The Docker examples disable networking and drop capabilities.

## Local Ghidra Mode

- Use only for trusted development environments.
- Set `DECOMP_MCP_INPUT_ROOT` and `DECOMP_MCP_OUTPUT_ROOT` explicitly.
- Ghidra analyzes the input file with the permissions of the local MCP server process.

## IDA Engine (`decompile_ida`)

The IDA engine gives up the Docker worker's sandbox. This is not a configuration choice: IDA cannot be redistributed inside the worker image, and an activated license is bound to its host, so the engine has to run on the host.

- **IDA parses the input on the host**, in a child process with the MCP server's own permissions — no network namespace, capability drop, or memory/CPU limit. A malicious binary crafted against an IDA loader or processor-module bug is being parsed outside a sandbox. Prefer `decompile_binary` for untrusted input.
- `binary_path` is still validated against `DECOMP_MCP_ALLOWED_INPUT_ROOTS` (docker-worker mode) or `DECOMP_MCP_INPUT_ROOT` (direct mode), and symlinks are resolved before the check.
- Input roots stay read-only. IDA writes its database next to the file it opens, so the runner copies the input into the artifact's `idb/` directory and opens the copy there; nothing is written back to the input root.
- The server never executes the input binary. IDA's own debugger is never started.
- The child process inherits the server's environment, plus `IDADIR` when `DECOMP_MCP_IDA_INSTALL_DIR` is set. Do not put secrets in the MCP server's environment if you enable this engine.
- `keep_idb=true` (the default) leaves an `.i64` database in the artifact directory. It embeds the analysed contents of the input, so treat artifact directories with the same care as the inputs themselves.

## Secrets

- API keys for LLM smoke tests are read only from environment variables.
- Do not put secrets in MCP config examples, artifact directories, logs, or test fixtures.

## Filesystem MCP

A separate filesystem MCP server is not part of the normal deployment. If one is used for a chat client without native file access, restrict it to the host artifact output directory only.
