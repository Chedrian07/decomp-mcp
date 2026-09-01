# decomp-mcp

`decomp-mcp` is a file-first MCP server for headless decompilation. It supports three engines:

- **Ghidra** for native binaries (ELF, Mach-O, PE) — exposed via `decompile_binary`
- **jadx** for Android/Java inputs (APK, DEX, JAR, AAR, AAB, CLASS) — exposed via `decompile_apk`
- **IDA Pro** (Hex-Rays, via idalib) for native binaries — exposed via `decompile_ida`

Ghidra and jadx are bundled in the same Docker image. IDA is different: it cannot be redistributed in an image and its license is tied to the host it was activated on, so `decompile_ida` always runs against an IDA installation on the host. See [Local IDA Mode](#local-ida-mode).

Every tool accepts a single input path, runs the engine, and writes reproducible decompilation artifacts under an output directory.

The MCP response never includes decompiled source bodies. It returns artifact paths, cache state, stats, warnings, entry-point `highlights`, and `next_steps` guidance so a coding agent can read only the files it needs. See [Response Shape](#response-shape).

## Quick Start

```bash
git clone <this repo> && cd decomp-mcp
./setup.sh
```

`setup.sh` does the whole install: it resolves (or installs) `uv`, syncs the project environment, builds the `linux/amd64` worker image with Ghidra and jadx, writes a ready-to-use `.mcp.json`, and then decompiles a generated sample end to end to prove the chain works. Nothing has to be path-edited by hand — the generated config embeds absolute paths to this checkout, to `uv`, and to `docker`.

Start your coding agent from the directory that received the config and the `decomp` server is there. Binaries under that directory can be decompiled; artifacts land in `./decompiled`.

Useful flags:

| Flag | Effect |
|---|---|
| `--target DIR` | Write `.mcp.json` into another workspace instead of this checkout |
| `--skip-build` | Reuse the existing worker image |
| `--rebuild` | Build with `--no-cache --pull` |
| `--smoke MODE` | `none`, `handshake`, or `full` (default) |
| `--input-root DIR` | Pin the allowed input root instead of using the client's cwd |
| `--output-root DIR` | Pin the artifact output root instead of `<client cwd>/decompiled` |
| `--client NAME` | Also register a global config: `codex`, `claude-desktop`, `opencode` |
| `--no-approve` | Skip pre-approving the server in `.claude/settings.local.json` |
| `--dry-run` | Show every step and path, write nothing |
| `--print-config` | Print the generated `.mcp.json` and exit |

By default `setup.sh` writes only `.mcp.json` and `.claude/settings.local.json` inside `--target`. Global client configuration files are touched only when you pass `--client`, and every such write is backed up first.

Re-running is safe. An unchanged config is left alone (no new backup), an existing config keeps its other servers and its file mode, and `--client=codex` refuses rather than appending a duplicate TOML table. If `docker build` fails but a usable image is already present, `setup.sh` reuses it only when the failure was a network error — and says so in the summary rather than reporting a clean success.

`--client=claude-desktop` pins absolute input and output roots, because Claude Desktop launches MCP servers from `/`; without pinning, the allowed input root would be the whole filesystem. It still needs a `filesystem` companion server to read the artifacts back — see `.mcp.claude-desktop.json.example`.

The default engine is Ghidra, via `docker-worker` execution mode and the `decompile_binary` tool. IDA is host-only and is deliberately not configured by `setup.sh`; see [Local IDA Mode](#local-ida-mode).

The rest of this README documents the manual equivalents of what `setup.sh` automates.

## Recommended Deployment

For Claude Code, OpenCode, Codex, and similar coding agents, run `decomp-mcp` as a local host MCP server and let it start a hardened Docker worker for each decompile job.

```text
Coding agent
  -> host decomp-mcp MCP server
    -> docker run decomp-mcp:0.1.0 worker
      -> Ghidra headless
      -> host artifact output directory
```

This keeps the product as one MCP server while still avoiding a host Ghidra/JDK install.

## Build Worker Image

`./setup.sh` builds this for you. To build it directly:

```bash
docker build --platform linux/amd64 -t decomp-mcp:0.1.0 .
```

Build and run the image as `linux/amd64` because the pinned Ghidra release ships the headless decompiler native executable for Linux x86_64. The same image bundles jadx so both `decompile_binary` and `decompile_apk` work without a second image.

The pinned jadx release is also SHA256-verified during the image build. If you change `JADX_VERSION`, update `JADX_ZIP_SHA256` to the matching release zip hash.

## Client MCP Configuration

`./setup.sh` generates this file. Run `./setup.sh --print-config` to see exactly what it would write. This section explains the result.

For Claude Code, OpenCode, Codex, and other coding-agent clients with native file reading, use only the `decomp` MCP server. The client reads returned `manifest_path`, `index_path`, and selected `functions/*.c` files with its own file tools.

```json
{
  "mcpServers": {
    "decomp": {
      "command": "/opt/homebrew/bin/uv",
      "args": [
        "run",
        "--frozen",
        "--project",
        "/Users/me/decomp-mcp",
        "decomp-mcp"
      ],
      "env": {
        "DECOMP_MCP_EXECUTION_MODE": "docker-worker",
        "DECOMP_MCP_DOCKER_IMAGE": "decomp-mcp:0.1.0",
        "DECOMP_MCP_DOCKER_COMMAND": "/usr/local/bin/docker",
        "DECOMP_MCP_ALLOWED_INPUT_ROOTS": "",
        "DECOMP_MCP_HOST_OUTPUT_ROOT": "",
        "DECOMP_MCP_OUTPUT_ROOT": ""
      }
    }
  }
}
```

Why it looks like that:

- **Absolute `command` and `DECOMP_MCP_DOCKER_COMMAND`.** A GUI-launched client runs with a minimal `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`), which contains neither `uv` nor `docker`. A bare `"uv"` fails to spawn there, and a bare `docker` makes every decompile fail with `Docker command not found`.
- **`--project`, never `--directory`.** `--project` keeps the client's workspace as the server's launch cwd; `--directory` would chdir into this checkout and make it the only decompilable directory.
- **`--frozen`.** Keeps a client-launched server from rewriting the tracked `uv.lock`. A missing or broken `.venv` is still rebuilt automatically.
- **The three empty roots.** Empty means "unset", which is what selects the cwd-relative defaults: the allowed input root becomes the client's launch cwd and artifacts go to `./decompiled` under it. Writing them explicitly also neutralises any stale `DECOMP_MCP_*_ROOT` export left in your shell profile.

The same config is available as `.mcp.json.example`.

Codex can also read MCP servers from `~/.codex/config.toml`; see `.codex.config.toml.example`, or run `./setup.sh --client=codex`. That example sets a longer `tool_timeout_sec` because Ghidra decompilation can run longer than Codex's default MCP tool timeout.

For Claude Desktop and chat clients that cannot read returned local paths by themselves, use `.mcp.claude-desktop.json.example`. It starts both:

- `decomp`: runs Ghidra and returns artifact paths
- `filesystem`: lets the client read the returned artifact files under `DECOMP_MCP_HOST_OUTPUT_ROOT`

Then call:

```json
{
  "binary_path": "/Users/me/rev/chal"
}
```

The server validates that `binary_path` resolves under one of `DECOMP_MCP_ALLOWED_INPUT_ROOTS`, mounts that binary's parent directory read-only into the Docker worker as `/input`, mounts `DECOMP_MCP_HOST_OUTPUT_ROOT` as `/output`, and returns host-visible artifact paths.

If `DECOMP_MCP_ALLOWED_INPUT_ROOTS` is unset, the allowed root is the MCP server's cwd. If `DECOMP_MCP_HOST_OUTPUT_ROOT` is unset, output goes to `./decompiled`.

Useful docker-worker environment variables:

- `DECOMP_MCP_DOCKER_IMAGE`: worker image, default `decomp-mcp:0.1.0`
- `DECOMP_MCP_DOCKER_PLATFORM`: default `linux/amd64`
- `DECOMP_MCP_ALLOWED_INPUT_ROOTS`: comma-separated host input roots
- `DECOMP_MCP_HOST_OUTPUT_ROOT`: host artifact output root
- `DECOMP_MCP_DOCKER_MEMORY`: default `8g`
- `DECOMP_MCP_DOCKER_CPUS`: default `4`
- `DECOMP_MCP_DOCKER_PIDS_LIMIT`: default `512`

## Container Server Mode

You can still run the MCP server inside Docker directly. This is useful for clients that prefer pre-mounted `/input` and `/output` roots.

```bash
docker run -i --rm \
  --platform linux/amd64 \
  --network none \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 512 \
  --memory 8g \
  --cpus 4 \
  -e DECOMP_MCP_EXECUTION_MODE=direct \
  -v "$(pwd)/binaries:/input:ro" \
  -v "$(pwd)/decompiled:/output:rw" \
  decomp-mcp:0.1.0
```

In this mode, call `decompile_binary` with a container path such as `/input/hello`.

## Local IDA Mode

`decompile_ida` never uses the Docker worker. IDA cannot be shipped inside a redistributable image, and an activated license is bound to its host, so the IDA engine always spawns a host subprocess:

```text
Coding agent
  -> host decomp-mcp MCP server
    -> <ida python> ida_scripts/decompile_artifacts.py
      -> idalib (libidalib) + Hex-Rays
      -> host artifact output directory
```

Requirements:

- IDA Pro 9.0 or newer installed on the host, launched at least once to accept the license terms
- The `idapro` wheel from `<IDA>/idalib/python` installed (`pip install idapro*.whl`) and activated (`python <IDA>/py-activate-idalib.py`)
- A Hex-Rays decompiler license for the target architecture; without one, `decompile_ida` still writes `index.json` and the metadata files but no pseudocode, and says so in `warnings`

Because idalib is single-threaded, opens exactly one database per process, and holds a license seat while that database is open, the engine runs in a throwaway child process and IDA runs are serialized across the artifact root.

Environment variables:

- `DECOMP_MCP_IDA_PYTHON`: interpreter that has the `idapro` wheel. Defaults to the interpreter running the server, which is usually *not* the right one — the wheel typically lives in whichever Python you ran `pip install idapro*.whl` with
- `DECOMP_MCP_IDA_INSTALL_DIR`: IDA installation directory; exported to the child as `IDADIR`, overriding `~/.idapro/ida-config.json`. Leave unset to use the activated install
- `DECOMP_MCP_IDA_SCRIPT_DIR`: directory holding `decompile_artifacts.py`. Only needed when `decomp-mcp` is installed outside its source tree

Example:

```bash
export DECOMP_MCP_IDA_PYTHON="$HOME/.pyenv/versions/3.12.11/bin/python3"
export DECOMP_MCP_ALLOWED_INPUT_ROOTS="$HOME/rev"
export DECOMP_MCP_HOST_OUTPUT_ROOT="$HOME/decompiled"
uv run decomp-mcp
```

Input roots stay read-only: IDA always writes its database next to the file it opens, so the runner copies the input into the artifact's `idb/` directory and opens the copy. The copy is deleted afterwards; the resulting `idb/<name>.i64` is kept unless you pass `keep_idb=false`, so you can reopen the analysed database in the IDA GUI or hand it to an idalib-based MCP server instead of re-analysing.

## Local Ghidra Mode

For development, you can run without Docker if Ghidra and JDK are installed locally.

Required packages:

- Python 3.11+
- `uv`
- JDK 21 64-bit
- Ghidra 12.x, currently pinned to 12.0.4 for artifact determinism

Example:

```bash
export DECOMP_MCP_EXECUTION_MODE=direct
export DECOMP_MCP_INPUT_ROOT="$HOME/rev"
export DECOMP_MCP_OUTPUT_ROOT="$HOME/decompiled"
export GHIDRA_HOME="$HOME/tools/ghidra_12.0.4_PUBLIC"
export GHIDRA_VERSION="12.0.4"
uv run decomp-mcp
```

## Artifact Output

Each artifact contains:

- `manifest.json`: stable metadata, options, paths, and stats
- `index.json`: function list without pseudocode bodies
- `index.jsonl`: one compact function record per line
- `failures.json`: failed function decompilations
- `functions/*.c`: per-function pseudocode (Ghidra or Hex-Rays, depending on the engine)
- `imports.json`, `exports.json`, `strings.json`, `sections.json`, `symbols.json`: lightweight static metadata
- `logs/runner.log` plus the engine log (`logs/ghidra.log` or `logs/ida.log`): execution logs
- `idb/<name>.i64`: the analysed IDA database, for `decompile_ida` artifacts with `keep_idb=true`

## Tools

### `decompile_binary`

Runs Ghidra on a native binary (ELF/Mach-O/PE) and creates or reuses a decompilation artifact.

Important parameters:

- `binary_path`: host path in `docker-worker` mode, `/input/...` path in container-server mode
- `force`: regenerate an existing artifact
- `profile`: `fast`, `default`, or `deep`; supplies timeout defaults when explicit timeout values are omitted
- `single_file`: also write `combined/all.c`
- `total_timeout_sec`: overall Ghidra subprocess timeout; defaults by profile
- `function_timeout_sec`: per-function decompiler timeout; defaults by profile

### `decompile_apk`

Runs jadx on Android/Java inputs (APK/DEX/JAR/AAR/AAB/CLASS) and creates or reuses a decompilation artifact. Sources land under `sources/<pkg>/<Class>.java`.

Important parameters:

- `apk_path`: host path in `docker-worker` mode, `/input/...` path in container-server mode
- `force`: regenerate an existing artifact
- `profile`: `fast`, `default`, or `deep`; supplies the total timeout when `total_timeout_sec` is omitted (jadx defaults are larger than Ghidra's: 600/1800/5400)
- `deobf`: enable jadx `--deobf` (default true). The CLI is always run with `--deobf-cfg-file-mode ignore` so any external `.jobf` mapping is ignored, keeping the cache key stable
- `show_bad_code`: jadx `--show-bad-code`
- `include_resources`: when false (default), runs with `--no-res`. When true, also writes `resources.json` and `strings.json`
- `classes_filter`: regex applied to `package.ClassName`
- `max_classes`: cap the number of indexed classes
- `single_file`: also write `combined/all.java`

The response shape is identical to `decompile_binary` (see [Response Shape](#response-shape)). Class-level details live in `index.json`/`index.jsonl` under a `classes` array. See `docs/jadx-artifact-format.md`.

### `decompile_ida`

Runs IDA Pro's Hex-Rays decompiler on a native binary via idalib and creates or reuses an artifact. Requires a host IDA install; see [Local IDA Mode](#local-ida-mode).

Important parameters:

- `binary_path`: always a host path, in every execution mode
- `force`, `profile`, `single_file`, `include_autonamed`, `filter_regex`, `min_function_size`, `max_functions`, `total_timeout_sec`: same meaning as `decompile_binary`
- `max_function_size`: skip functions larger than this many bytes; `0` (default) disables the cap. There is no per-function timeout equivalent to Ghidra's `function_timeout_sec` — Hex-Rays runs as an uninterruptible in-process call, so a size cap is the only way to avoid stalling on a pathological function short of `total_timeout_sec`
- `run_auto_analysis`: run IDA's full auto-analysis first (default true). Disabling it is much faster and much worse
- `keep_idb`: keep the analysed database at `idb/<name>.i64` (default true). Deliberately *not* part of the cache key, so a cached artifact keeps whatever its first run produced; use `force=true` to change it

The artifact layout matches `decompile_binary` exactly, so the two native engines' `index.json` files have identical fields. Match functions across engines by **name, not address**: the engines choose different image bases for position-independent binaries, so the same function usually has different addresses in a Ghidra artifact and an IDA one.

## Response Shape

`decompile_binary`, `decompile_apk`, and `decompile_ida` all return the same top-level object. It never contains source; it points at the files the agent should read next.

- `status`: `ok` (no function/class *failed* — but some may be intentionally skipped by `filter_regex`/`max_functions`/`min_function_size`/`include_autonamed` or `classes_filter`/`max_classes`, so check `stats.skipped` and the per-item status in `index.json`), `partial` (some functions/classes failed — see `failures.json`), or `failed` (nothing usable). On a cache hit this reflects the *reused* artifact's real quality, not a generic "cached".
- `cache_hit`: `true` when a prior matching artifact was reused instead of re-running the engine.
- `engine`: `ghidra`, `jadx`, or `ida` (`null` in an early worker-start failure before an engine is dispatched).
- `artifact_id`: stable id derived from name, input sha256, and options.
- `artifact_dir`, `manifest_path`, `index_path`: host-visible paths to read. Read `index_path` first, then open only the `functions/*.c` (or `sources/**/*.java`) files you need.
- `highlights`: a short list of entry-point candidates (e.g. `main`/`entry`/exports for binaries, `*Activity`/`*Main` for APKs) to start from.
- `next_steps`: human-readable guidance for the returned `status`, including recovery hints (e.g. retry with `profile="deep"` or a larger timeout on a timeout failure).
- `binary_sha256`, `stats`, `warnings`: triage details.
- `debug`: in-container paths (`container_artifact_dir`, …) that are only meaningful inside the worker; ignore these on the host.

Long decompiles (especially `profile="deep"`) emit periodic MCP progress notifications so the client's tool timeout does not fire mid-run.

Set `DECOMP_MCP_LOG_LEVEL` (e.g. `DEBUG`) to control server/worker log verbosity; logs go to stderr and never contain secrets.

### `clear_cache`

Deletes failed artifacts or all artifacts under the active artifact output root. Engine-agnostic — Ghidra, jadx, and IDA artifacts share the same artifact root and cache rules.

## No Filesystem Companion Required

The deployed product is a single MCP server. Coding agents already have file-reading capabilities, so they can read the returned `manifest_path`, `index_path`, and selected `functions/*.c` files directly.

A separate filesystem MCP server is only for chat clients such as Claude Desktop when they cannot read local files from returned paths. It is not part of the normal Claude Code/OpenCode/Codex deployment.

## LLM E2E Client

The LLM client uses OpenAI-compatible environment variables only:

```bash
export DECOMP_MCP_LLM_API_KEY="..."
export DECOMP_MCP_LLM_BASE_URL="https://example.invalid"
export DECOMP_MCP_LLM_MODEL="gpt-5.4-mini"
decomp-mcp-llm-e2e /path/to/artifact
```

Never commit API keys or place them in project files.

## Local Tests

This repository has no CI. These commands are the only gate, so run them before you push.

Unit and Docker/Ghidra integration tests:

```bash
uv run --extra dev pytest tests/unit tests/integration/test_docker_decompile.py
```

Full mandatory test suite, including live LLM E2E:

```bash
DECOMP_MCP_LLM_API_KEY="..." \
DECOMP_MCP_LLM_BASE_URL="https://example.invalid" \
DECOMP_MCP_LLM_MODEL="gpt-5.4-mini" \
uv run --extra dev pytest
```

The Docker integration tests build the image and run both container-server and host docker-worker flows. The LLM E2E test intentionally fails if `DECOMP_MCP_LLM_API_KEY` or `DECOMP_MCP_LLM_BASE_URL` is missing.

`tests/unit/test_setup_script.py` covers `setup.sh` without needing Docker: it parses the script with `bash -n`, rejects bash-4-only syntax that macOS's bash 3.2 cannot run, checks `--help` under a POSIX `sh`, and drives a fake `docker` CLI. It also runs `shellcheck -S style` when `shellcheck` is installed; findings differ between releases, so 0.11.0 is the reference:

```bash
docker run --rm -v "$PWD:/mnt" -w /mnt koalaman/shellcheck:v0.11.0 -S style setup.sh
```

Changes to `setup.sh` should additionally be exercised on Linux, since macOS cannot reach those paths. Copying the repo to a path that is bind-mounted identically inside and outside lets the worker's own mounts resolve against the host daemon:

```bash
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v /private/tmp/decomp-linux:/private/tmp/decomp-linux \
  -w /private/tmp/decomp-linux debian:bookworm-slim ./setup.sh
```

Secrets are read from environment variables only and are not written to artifacts or logs.
