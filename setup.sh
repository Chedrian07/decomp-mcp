#!/usr/bin/env bash
#
# setup.sh - one-shot installer for decomp-mcp.
#
# Syncs the Python environment, builds the Ghidra/jadx worker image, verifies the
# whole chain end to end, and writes a ready-to-use .mcp.json. Nothing has to be
# path-edited by hand.
#
# The default engine is Ghidra (docker-worker execution mode, decompile_binary).
# IDA is host-only and is deliberately not configured here; see README.md.

if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
# `sh setup.sh` on macOS is bash in POSIX mode. Leave POSIX mode rather than
# re-exec'ing: an exported SHELLOPTS survives exec and would loop forever.
case "${SHELLOPTS:-}" in
  *posix*) set +o posix ;;
esac

set -euo pipefail

# macOS ships bash 3.2, so this script stays 3.2-compatible: no associative
# arrays, no ${var,,}, no mapfile/readarray, no `timeout`, no `sed -i`.

DEFAULT_IMAGE="decomp-mcp:0.1.0"
SERVER_NAME="decomp"

OPT_SKIP_BUILD=0
OPT_REBUILD=0
OPT_SMOKE="full"
OPT_TARGET=""
OPT_IMAGE="$DEFAULT_IMAGE"
OPT_CLIENTS=""
OPT_APPROVE=1
OPT_BOOTSTRAP=1
OPT_RELOCK=0
OPT_DRY_RUN=0
OPT_PRINT_CONFIG=0
OPT_NO_COLOR=0
OPT_INPUT_ROOT=""
OPT_OUTPUT_ROOT=""

TMP_FILES=""
STEP_NO=0
STEP_TOTAL=0
LOG_DIR=""
IMAGE_STALE=0
CLIENT_FAILED=0
RWT_PID=""
MKTMP_PATH=""
JSON_UPSERT_RESULT=""
JSON_UPSERT_ERROR=""

# Roots baked into the emitted config. Empty means "unset", which makes the
# server use its launch cwd - the right default for a terminal-launched client.
EMIT_INPUT_ROOT=""
EMIT_OUTPUT_ROOT=""

# ---------------------------------------------------------------- plumbing ---

cleanup() {
  local status=$? file
  if [ -n "$TMP_FILES" ]; then
    while IFS= read -r file; do
      if [ -n "$file" ]; then rm -f "$file"; fi
    done <<EOF
$TMP_FILES
EOF
  fi
  return "$status"
}
trap cleanup EXIT
trap 'if [ -n "$RWT_PID" ]; then kill -9 "$RWT_PID" 2>/dev/null || true; fi; exit 130' INT
trap 'if [ -n "$RWT_PID" ]; then kill -9 "$RWT_PID" 2>/dev/null || true; fi; exit 143' TERM

track_tmp() { TMP_FILES="$TMP_FILES$1
"; }

# Sets MKTMP_PATH. Deliberately not a command substitution at the call site:
# that would run track_tmp in a subshell and lose the cleanup registration.
mktmp() {
  MKTMP_PATH=$(mktemp "$1") || return 1
  track_tmp "$MKTMP_PATH"
}

setup_colors() {
  C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_YELLOW=""; C_GREEN=""; C_CYAN=""
  if [ "$OPT_NO_COLOR" -eq 0 ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    C_RESET=$(printf '\033[0m')
    C_BOLD=$(printf '\033[1m')
    C_DIM=$(printf '\033[2m')
    C_RED=$(printf '\033[31m')
    C_YELLOW=$(printf '\033[33m')
    C_GREEN=$(printf '\033[32m')
    C_CYAN=$(printf '\033[36m')
  fi
}

step() {
  STEP_NO=$((STEP_NO + 1))
  printf '%s[%d/%d]%s %s%s%s\n' "$C_DIM" "$STEP_NO" "$STEP_TOTAL" "$C_RESET" "$C_BOLD" "$1" "$C_RESET"
}
info() { printf '      %s\n' "$1"; }
detail() { printf '      %s%s%s\n' "$C_DIM" "$1" "$C_RESET"; }
good() { printf '      %s%s%s\n' "$C_GREEN" "$1" "$C_RESET"; }
warn() { printf '      %swarning: %s%s\n' "$C_YELLOW" "$1" "$C_RESET" >&2; }
die() {
  printf '\n%serror:%s %s\n' "$C_RED" "$C_RESET" "$1" >&2
  exit 1
}
die_usage() {
  printf 'error: %s\n\n' "$1" >&2
  usage >&2
  exit 2
}

# run_with_timeout SECONDS CMD... -- 124 on timeout, 130 when interrupted.
# macOS has no coreutils `timeout`, and a half-booted Docker daemon hangs forever.
run_with_timeout() {
  local secs=$1 waited rc
  shift
  "$@" &
  RWT_PID=$!
  waited=0
  while kill -0 "$RWT_PID" 2>/dev/null; do
    if [ "$waited" -ge "$((secs * 10))" ]; then
      kill -9 "$RWT_PID" 2>/dev/null || true
      wait "$RWT_PID" 2>/dev/null || true
      RWT_PID=""
      return 124
    fi
    # A signalled `sleep` is how Ctrl-C reaches this loop: the child is started
    # in the background, so it does not get the terminal's SIGINT itself.
    if ! sleep 0.1; then
      kill -9 "$RWT_PID" 2>/dev/null || true
      wait "$RWT_PID" 2>/dev/null || true
      RWT_PID=""
      return 130
    fi
    waited=$((waited + 1))
  done
  if wait "$RWT_PID"; then rc=0; else rc=$?; fi
  RWT_PID=""
  return "$rc"
}

resolve_script_dir() {
  local src="${BASH_SOURCE[0]:-$0}" dir
  while [ -L "$src" ]; do
    dir=$(cd -P "$(dirname "$src")" >/dev/null 2>&1 && pwd)
    src=$(readlink "$src")
    case "$src" in
      /*) ;;
      *) src="$dir/$src" ;;
    esac
  done
  cd -P "$(dirname "$src")" >/dev/null 2>&1 && pwd
}

timestamp() { date -u +%Y%m%dT%H%M%SZ; }

absolutise() {
  case $1 in
    /*) printf '%s' "$1" ;;
    *) printf '%s' "$(cd -P "$(dirname "$1")" && pwd)/$(basename "$1")" ;;
  esac
}

# JSON string escaping without jq or an interpreter: the payload is only ever
# filesystem paths and an image tag.
json_escape() {
  local s=$1
  case $s in
    *[[:cntrl:]]*) die "path contains a control character, refusing to write JSON: $s" ;;
  esac
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

usage() {
  cat <<'EOF'
decomp-mcp setup - build the worker image and write a ready-to-use MCP config.

Usage: ./setup.sh [options]

By default this script:
  1. resolves (or installs) uv and docker
  2. runs `uv sync --locked` for the project environment
  3. builds the linux/amd64 worker image (Ghidra + jadx)
  4. writes ./.mcp.json pointing at this checkout, with absolute binary paths
  5. decompiles a generated sample end to end to prove the chain works

Options:
  --target DIR        Directory that receives .mcp.json  (default: this repo)
  --image TAG         Worker image tag                   (default: decomp-mcp:0.1.0)
  --skip-build        Reuse an existing worker image instead of building
  --rebuild           Build with --no-cache --pull
  --smoke MODE        none | handshake | full            (default: full)
  --input-root DIR    Pin the allowed input root instead of using the client cwd
  --output-root DIR   Pin the artifact output root instead of <client cwd>/decompiled
  --client NAME       Also register a global client config: codex,
                      claude-desktop, opencode. Repeatable. Off by default;
                      each write is backed up first.
  --approve           Pre-approve the server in .claude/settings.local.json (default)
  --no-approve        Do not pre-approve the server in .claude/settings.local.json
  --no-bootstrap      Fail instead of installing uv when it is missing
  --relock            Refresh uv.lock if it has drifted from pyproject.toml
  -n, --dry-run       Show what would happen; write nothing, run no docker
  --print-config      Print the generated .mcp.json and exit
  --no-color          Disable coloured output
  -h, --help          Show this help

Exit codes: 0 success, 1 runtime failure, 2 usage error.
EOF
}

add_client() {
  case $1 in
    codex | claude-desktop | opencode) ;;
    *) die_usage "unknown --client value '$1' (valid: codex, claude-desktop, opencode)" ;;
  esac
  case "
$OPT_CLIENTS" in
    *"
$1
"*) return 0 ;;
  esac
  OPT_CLIENTS="$OPT_CLIENTS$1
"
}

has_client() {
  case "
$OPT_CLIENTS" in
    *"
$1
"*) return 0 ;;
  esac
  return 1
}

# ------------------------------------------------------------ argument parse --

while [ $# -gt 0 ]; do
  case $1 in
    --skip-build) OPT_SKIP_BUILD=1; shift ;;
    --rebuild) OPT_REBUILD=1; shift ;;
    --smoke) [ $# -ge 2 ] || die_usage "--smoke requires a value"; OPT_SMOKE=$2; shift 2 ;;
    --smoke=*) OPT_SMOKE=${1#*=}; shift ;;
    --target) [ $# -ge 2 ] || die_usage "--target requires a value"; OPT_TARGET=$2; shift 2 ;;
    --target=*) OPT_TARGET=${1#*=}; shift ;;
    --image) [ $# -ge 2 ] || die_usage "--image requires a value"; OPT_IMAGE=$2; shift 2 ;;
    --image=*) OPT_IMAGE=${1#*=}; shift ;;
    --input-root) [ $# -ge 2 ] || die_usage "--input-root requires a value"; OPT_INPUT_ROOT=$2; shift 2 ;;
    --input-root=*) OPT_INPUT_ROOT=${1#*=}; shift ;;
    --output-root) [ $# -ge 2 ] || die_usage "--output-root requires a value"; OPT_OUTPUT_ROOT=$2; shift 2 ;;
    --output-root=*) OPT_OUTPUT_ROOT=${1#*=}; shift ;;
    --client) [ $# -ge 2 ] || die_usage "--client requires a value"; add_client "$2"; shift 2 ;;
    --client=*) add_client "${1#*=}"; shift ;;
    --approve) OPT_APPROVE=1; shift ;;
    --no-approve) OPT_APPROVE=0; shift ;;
    --no-bootstrap) OPT_BOOTSTRAP=0; shift ;;
    --relock) OPT_RELOCK=1; shift ;;
    -n | --dry-run) OPT_DRY_RUN=1; shift ;;
    --print-config) OPT_PRINT_CONFIG=1; shift ;;
    --no-color) OPT_NO_COLOR=1; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; break ;;
    -*) die_usage "unknown option: $1" ;;
    *) die_usage "unexpected argument: $1" ;;
  esac
done

setup_colors

case $OPT_SMOKE in
  none | handshake | full) ;;
  *) die_usage "--smoke must be none, handshake or full (got '$OPT_SMOKE')" ;;
esac
if [ "$OPT_SKIP_BUILD" -eq 1 ] && [ "$OPT_REBUILD" -eq 1 ]; then
  die_usage "--skip-build and --rebuild are mutually exclusive"
fi
[ -n "$OPT_IMAGE" ] || die_usage "--image requires a non-empty tag"

REPO_DIR=$(resolve_script_dir)
if [ ! -f "$REPO_DIR/pyproject.toml" ] || [ ! -f "$REPO_DIR/Dockerfile" ]; then
  die "setup.sh must live inside the decomp-mcp checkout (looked in $REPO_DIR)"
fi

TARGET_DIR=${OPT_TARGET:-$REPO_DIR}
[ -d "$TARGET_DIR" ] || die "--target directory does not exist: $TARGET_DIR"
TARGET_DIR=$(cd -P "$TARGET_DIR" && pwd)
if [ "$OPT_PRINT_CONFIG" -eq 0 ] && [ "$OPT_DRY_RUN" -eq 0 ] && [ ! -w "$TARGET_DIR" ]; then
  die "--target directory is not writable: $TARGET_DIR"
fi
MCP_JSON="$TARGET_DIR/.mcp.json"

if [ -n "$OPT_INPUT_ROOT" ]; then
  [ -d "$OPT_INPUT_ROOT" ] || die "--input-root directory does not exist: $OPT_INPUT_ROOT"
  EMIT_INPUT_ROOT=$(cd -P "$OPT_INPUT_ROOT" && pwd)
fi
if [ -n "$OPT_OUTPUT_ROOT" ]; then
  EMIT_OUTPUT_ROOT=$(absolutise "$OPT_OUTPUT_ROOT")
fi

# --------------------------------------------------------- binary resolution --

resolve_uv_bin() {
  local found candidate
  found=$(command -v uv 2>/dev/null || true)
  if [ -z "$found" ]; then
    for candidate in "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv" \
      "${XDG_BIN_HOME:-}/uv" /opt/homebrew/bin/uv /usr/local/bin/uv; do
      if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        found=$candidate
        break
      fi
    done
  fi
  [ -n "$found" ] || return 1
  absolutise "$found"
}

resolve_docker_bin() {
  local found candidate
  found=$(command -v docker 2>/dev/null || true)
  if [ -z "$found" ]; then
    for candidate in /usr/local/bin/docker /opt/homebrew/bin/docker \
      "$HOME/.docker/bin/docker" "$HOME/.orbstack/bin/docker" \
      /Applications/Docker.app/Contents/Resources/bin/docker; do
      if [ -x "$candidate" ]; then
        found=$candidate
        break
      fi
    done
  fi
  [ -n "$found" ] || return 1
  absolutise "$found"
}

# ------------------------------------------------------------ config writer ---

# mcp_json_body [INPUT_ROOT] [OUTPUT_ROOT]
# Emits a full .mcp.json document. The roots default to EMIT_INPUT_ROOT and
# EMIT_OUTPUT_ROOT; empty means "unset", i.e. cwd-relative.
mcp_json_body() {
  local uv repo image docker in_root out_root
  uv=$(json_escape "${UV_BIN:-uv}")
  repo=$(json_escape "$REPO_DIR")
  image=$(json_escape "$OPT_IMAGE")
  docker=$(json_escape "${DOCKER_BIN:-docker}")
  in_root=$(json_escape "${1-$EMIT_INPUT_ROOT}")
  out_root=$(json_escape "${2-$EMIT_OUTPUT_ROOT}")
  cat <<JSON
{
  "mcpServers": {
    "$SERVER_NAME": {
      "command": "$uv",
      "args": [
        "run",
        "--frozen",
        "--project",
        "$repo",
        "decomp-mcp"
      ],
      "env": {
        "DECOMP_MCP_EXECUTION_MODE": "docker-worker",
        "DECOMP_MCP_DOCKER_IMAGE": "$image",
        "DECOMP_MCP_DOCKER_COMMAND": "$docker",
        "DECOMP_MCP_ALLOWED_INPUT_ROOTS": "$in_root",
        "DECOMP_MCP_HOST_OUTPUT_ROOT": "$out_root",
        "DECOMP_MCP_OUTPUT_ROOT": ""
      }
    }
  }
}
JSON
}

if [ "$OPT_PRINT_CONFIG" -eq 1 ]; then
  UV_BIN=$(resolve_uv_bin || printf 'uv')
  DOCKER_BIN=$(resolve_docker_bin || printf 'docker')
  case $UV_BIN in
    /*) ;;
    *) warn "uv was not found, so the printed config uses a bare \"uv\" command that a GUI-launched client cannot resolve" ;;
  esac
  case $DOCKER_BIN in
    /*) ;;
    *) warn "docker was not found, so the printed config uses a bare \"docker\" command" ;;
  esac
  mcp_json_body
  exit 0
fi

# json_upsert FILE STYLE PAYLOAD_FILE
#   STYLE: mcpServers | opencode | enabled
# Merges without clobbering unrelated keys, preserves the file mode, backs up
# only when the file actually changes, and reports what it did in
# JSON_UPSERT_RESULT (unchanged | created | updated <backup> | replaced <backup>).
json_upsert() {
  local file=$1 style=$2 payload=${3:-} out err rc=0
  mktmp "${TMPDIR:-/tmp}/decomp-setup-out.XXXXXX" || return 1
  out=$MKTMP_PATH
  mktmp "${TMPDIR:-/tmp}/decomp-setup-err.XXXXXX" || return 1
  err=$MKTMP_PATH
  "$VENV_PY" - "$file" "$style" "$payload" ".bak.$(timestamp).$$" >"$out" 2>"$err" <<'PY' || rc=$?
import json, os, shutil, stat, sys

path, style, payload_path, backup_suffix = sys.argv[1:5]

payload = None
if style != "enabled":
    with open(payload_path) as fh:
        payload = json.load(fh)["mcpServers"]

data = {}
existed = os.path.exists(path)
broken = False
if existed:
    try:
        with open(path) as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            data = loaded
        else:
            broken = True
    except (OSError, ValueError):
        broken = True

before = json.dumps(data, sort_keys=True)

if style == "enabled":
    enabled = data.get("enabledMcpjsonServers")
    enabled = list(enabled) if isinstance(enabled, list) else []
    if "decomp" not in enabled:
        enabled.append("decomp")
    data["enabledMcpjsonServers"] = enabled
elif style == "opencode":
    servers = data.get("mcp")
    servers = servers if isinstance(servers, dict) else {}
    for name, spec in payload.items():
        servers[name] = {
            "type": "local",
            "command": [spec["command"]] + list(spec.get("args", [])),
            "environment": spec.get("env", {}),
            "enabled": True,
        }
    data["mcp"] = servers
else:
    servers = data.get("mcpServers")
    servers = servers if isinstance(servers, dict) else {}
    servers.update(payload)
    data["mcpServers"] = servers

if not broken and existed and json.dumps(data, sort_keys=True) == before:
    print("unchanged")
    raise SystemExit(0)

mode = 0o644
backup = ""
if existed:
    mode = stat.S_IMODE(os.stat(path).st_mode)
    backup = path + backup_suffix
    shutil.copy2(path, backup)

tmp = path + ".decomp-setup-tmp"
with open(tmp, "w") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
os.chmod(tmp, mode)
os.replace(tmp, path)

if broken:
    print("replaced " + backup)
elif backup:
    print("updated " + backup)
else:
    print("created")
PY
  JSON_UPSERT_RESULT=$(cat "$out" 2>/dev/null || true)
  JSON_UPSERT_ERROR=$(tail -1 "$err" 2>/dev/null || true)
  return "$rc"
}

report_upsert() {
  local label=$1 file=$2 backup
  case $JSON_UPSERT_RESULT in
    unchanged) good "$file already has an up-to-date '$SERVER_NAME' entry" ;;
    created) good "wrote $file" ;;
    updated*)
      backup=${JSON_UPSERT_RESULT#updated }
      good "$label $file"
      detail "backup: $backup" ;;
    replaced*)
      backup=${JSON_UPSERT_RESULT#replaced }
      warn "$file was not usable JSON and has been replaced"
      warn "previous contents saved at $backup" ;;
    *) good "$label $file" ;;
  esac
}

# ------------------------------------------------------------- step budget ----

# prerequisites, python env, worker image, write config
STEP_TOTAL=4
if [ "$OPT_SMOKE" != "none" ]; then STEP_TOTAL=$((STEP_TOTAL + 1)); fi
if [ -n "$OPT_CLIENTS" ]; then STEP_TOTAL=$((STEP_TOTAL + 1)); fi

printf '\n%s%sdecomp-mcp setup%s\n' "$C_BOLD" "$C_CYAN" "$C_RESET"
detail "repo    $REPO_DIR"
detail "config  $MCP_JSON"
detail "image   $OPT_IMAGE"
if [ "$OPT_DRY_RUN" -eq 1 ]; then
  printf '      %sdry run - nothing will be written or executed%s\n' "$C_YELLOW" "$C_RESET"
fi
printf '\n'

# ------------------------------------------------- 1. resolve uv and docker ---

step "Checking prerequisites"

UV_BIN=$(resolve_uv_bin || true)
if [ -z "$UV_BIN" ]; then
  if [ "$OPT_BOOTSTRAP" -eq 0 ]; then
    die "uv not found. Install it with:
       curl -LsSf https://astral.sh/uv/install.sh | sh
     then re-run ./setup.sh"
  fi
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    info "uv would be installed to $HOME/.local/bin/uv"
    UV_BIN="$HOME/.local/bin/uv"
  else
    info "uv not found, installing from https://astral.sh/uv"
    # UV_INSTALL_DIR has to be set on the shell that runs the installer: an env
    # prefix on a pipeline binds to the first command only. Without it the
    # installer honours XDG_BIN_HOME and lands somewhere we would not look.
    if ! curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR="$HOME/.local/bin" sh -s -- --quiet; then
      die "uv installation failed. Install it manually and re-run ./setup.sh"
    fi
    # Do not re-probe with `command -v`: the installer only edits shell profiles,
    # so this shell's PATH is unchanged.
    UV_BIN="$HOME/.local/bin/uv"
    [ -x "$UV_BIN" ] || die "uv installer finished but $UV_BIN is missing"
  fi
fi
if [ "$OPT_DRY_RUN" -eq 0 ]; then
  UV_VERSION=$("$UV_BIN" --version 2>/dev/null || true)
  [ -n "$UV_VERSION" ] || die "uv at $UV_BIN is not runnable"
  info "uv       $UV_BIN ($UV_VERSION)"
else
  info "uv       $UV_BIN"
fi

DOCKER_BIN=$(resolve_docker_bin || true)
if [ -z "$DOCKER_BIN" ]; then
  # A dry run is a preview, so report the gap instead of refusing to plan.
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    warn "docker CLI not found; a real run would stop here"
    DOCKER_BIN="docker"
  else
    die "docker CLI not found.
     Install Docker Desktop, OrbStack, colima or podman-docker, then re-run ./setup.sh"
  fi
fi

DOCKER_HOST_ARCH=""
if [ "$OPT_DRY_RUN" -eq 1 ]; then
  info "docker   $DOCKER_BIN"
else
  mktmp "${TMPDIR:-/tmp}/decomp-setup-docker.XXXXXX" || die "could not create a temporary file"
  DOCKER_ERR=$MKTMP_PATH
  DOCKER_RC=0
  DOCKER_SERVER=$(run_with_timeout 20 "$DOCKER_BIN" version --format '{{.Server.Version}}' 2>"$DOCKER_ERR") || DOCKER_RC=$?
  if [ "$DOCKER_RC" -ne 0 ]; then
    DOCKER_MSG=$(cat "$DOCKER_ERR" 2>/dev/null || true)
    if [ "$DOCKER_RC" -eq 130 ]; then exit 130; fi
    if [ "$DOCKER_RC" -eq 124 ]; then
      die "the Docker daemon accepted a connection but did not answer within 20s.
     It is probably still starting up. Wait a moment and re-run ./setup.sh"
    fi
    case $DOCKER_MSG in
      *"permission denied"*)
        die "cannot talk to the Docker daemon (permission denied).
     On Linux: sudo usermod -aG docker \"\$USER\" and log back in." ;;
      *)
        die "the Docker daemon is not reachable:
       $DOCKER_MSG
     Start it first - e.g. 'open -a Docker', 'open -a OrbStack', 'colima start',
     or 'sudo systemctl start docker' - then re-run ./setup.sh" ;;
    esac
  fi
  DOCKER_HOST_ARCH=$("$DOCKER_BIN" info --format '{{.Architecture}}' 2>/dev/null || true)
  info "docker   $DOCKER_BIN (server $DOCKER_SERVER, ${DOCKER_HOST_ARCH:-unknown})"
fi

LOG_DIR="$REPO_DIR/.decomp-setup/$(timestamp)"
if [ "$OPT_DRY_RUN" -eq 0 ]; then
  mkdir -p "$LOG_DIR" || die "could not create the log directory $LOG_DIR"
  # Keep the last few runs only; these directories are pure debugging aids.
  find "$REPO_DIR/.decomp-setup" -mindepth 1 -maxdepth 1 -type d 2>/dev/null |
    sort -r | tail -n +6 |
    while IFS= read -r stale; do
      if [ -n "$stale" ]; then rm -rf "$stale"; fi
    done
fi

# --------------------------------------------------- 2. sync python project ---

step "Syncing the project environment"
VENV_PY="$REPO_DIR/.venv/bin/python"
if [ "$OPT_DRY_RUN" -eq 1 ]; then
  detail "$UV_BIN sync --project $REPO_DIR --locked"
else
  SYNC_LOG="$LOG_DIR/sync.log"
  SYNC_RC=0
  "$UV_BIN" sync --project "$REPO_DIR" --locked --no-progress >"$SYNC_LOG" 2>&1 || SYNC_RC=$?
  if [ "$SYNC_RC" -ne 0 ]; then
    SYNC_MSG=$(cat "$SYNC_LOG" 2>/dev/null || true)
    case $SYNC_MSG in
      *"needs to be updated"* | *"not up-to-date"*)
        if [ "$OPT_RELOCK" -eq 1 ]; then
          warn "uv.lock has drifted from pyproject.toml, refreshing it (--relock)"
          "$UV_BIN" lock --project "$REPO_DIR" --no-progress || die "uv lock failed"
          "$UV_BIN" sync --project "$REPO_DIR" --locked --no-progress || die "uv sync failed after relock"
        else
          die "uv.lock is out of date with pyproject.toml.
     Re-run with ./setup.sh --relock to regenerate uv.lock (it is tracked by git).
     Full log: $SYNC_LOG"
        fi ;;
      *)
        printf '\n' >&2
        tail -30 "$SYNC_LOG" >&2 || true
        die "uv sync failed (exit $SYNC_RC). Full log: $SYNC_LOG" ;;
    esac
  fi
  [ -x "$VENV_PY" ] || die "uv sync finished but $VENV_PY is missing"
  good "$("$VENV_PY" -V 2>&1) in $REPO_DIR/.venv"
fi

# ------------------------------------------------------- 3. the worker image --

BUILD_LOG="$LOG_DIR/build.log"

image_arch() {
  "$DOCKER_BIN" image inspect --format '{{.Architecture}}/{{.Os}}' "$OPT_IMAGE" 2>/dev/null || true
}

build_failure_is_transient() {
  grep -qE 'dial tcp|no such host|TLS handshake|toomanyrequests|i/o timeout|connection refused|context deadline exceeded|[Tt]emporary failure in name resolution|net/http: request canceled' "$BUILD_LOG"
}

check_amd64_emulation() {
  # Ghidra only ships a linux_x86_64 decompiler binary, so the worker image must
  # be amd64 even on Apple Silicon. Probe cheaply instead of failing 10 minutes in.
  case ${DOCKER_HOST_ARCH:-} in
    aarch64 | arm64) ;;
    *) return 0 ;;
  esac
  local out rc
  rc=0
  out=$("$DOCKER_BIN" run --rm --platform linux/amd64 alpine:3 true 2>&1) || rc=$?
  if [ "$rc" -eq 0 ]; then return 0; fi
  case $out in
    *"exec format error"*)
      die "this host cannot run linux/amd64 images, which the Ghidra worker requires.
     Docker Desktop : Settings > General > 'Use Rosetta for x86_64/amd64 emulation'
     colima         : colima delete && colima start --vm-type=vz --vz-rosetta
     Linux on arm64 : docker run --privileged --rm tonistiigi/binfmt --install amd64" ;;
    *)
      warn "could not verify linux/amd64 emulation (probe image unavailable?); continuing"
      return 0 ;;
  esac
}

if [ "$OPT_SKIP_BUILD" -eq 1 ]; then
  step "Verifying the worker image"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    detail "$DOCKER_BIN image inspect $OPT_IMAGE"
  else
    ARCH=$(image_arch)
    case $ARCH in
      amd64/linux) good "$OPT_IMAGE is present (linux/amd64)" ;;
      "") die "--skip-build was given but image $OPT_IMAGE does not exist. Build it with:
       docker build --platform linux/amd64 -t $OPT_IMAGE $REPO_DIR" ;;
      *) die "image $OPT_IMAGE is $ARCH but Ghidra headless needs amd64/linux. Rebuild with:
       docker build --platform linux/amd64 -t $OPT_IMAGE $REPO_DIR" ;;
    esac
  fi
else
  step "Building the worker image (Ghidra + jadx)"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    detail "$DOCKER_BIN build --platform linux/amd64 -t $OPT_IMAGE $REPO_DIR"
  else
    check_amd64_emulation
    if [ -z "$(image_arch)" ]; then
      info "first build downloads ~1.2 GB (Ghidra, jadx, JDK 21); this takes a few minutes"
    fi
    BUILD_ARGS="--platform linux/amd64"
    # --progress is a BuildKit flag. A CLI without the buildx plugin (static
    # install, podman-docker, older packages) falls back to the legacy builder
    # and rejects it outright. Legacy still honours --platform, so only the
    # progress formatting is lost.
    if "$DOCKER_BIN" buildx version >/dev/null 2>&1; then
      BUILD_ARGS="$BUILD_ARGS --progress=plain"
    fi
    if [ "$OPT_REBUILD" -eq 1 ]; then BUILD_ARGS="$BUILD_ARGS --no-cache --pull"; fi
    BUILD_RC=0
    # shellcheck disable=SC2086
    "$DOCKER_BIN" build $BUILD_ARGS -f "$REPO_DIR/Dockerfile" -t "$OPT_IMAGE" "$REPO_DIR" 2>&1 |
      tee "$BUILD_LOG" |
      awk -v pre="      $C_DIM" -v post="$C_RESET" \
        '/^#[0-9]+ (\[|DONE|CACHED|ERROR)/ || /^Step [0-9]+\/[0-9]+ :/ || /^Successfully / \
           { print pre $0 post; fflush() }' || BUILD_RC=$?
    ARCH=$(image_arch)
    if [ "$BUILD_RC" -ne 0 ]; then
      # Falling back to an already-built image is only defensible when the build
      # failed for network reasons and the user did not explicitly ask to rebuild.
      if [ "$OPT_REBUILD" -eq 1 ] || [ "$ARCH" != "amd64/linux" ] || ! build_failure_is_transient; then
        printf '\n' >&2
        tail -40 "$BUILD_LOG" >&2 || true
        die "docker build failed (exit $BUILD_RC). Full log: $BUILD_LOG"
      fi
      IMAGE_STALE=1
      warn "docker build could not reach the network; reusing the linux/amd64"
      warn "$OPT_IMAGE that is already present. It may be out of date."
      warn "full build log: $BUILD_LOG"
    else
      [ "$ARCH" = "amd64/linux" ] ||
        die "build succeeded but $OPT_IMAGE reports architecture '$ARCH', expected amd64/linux.
     Ghidra headless only ships a linux_x86_64 decompiler. Full log: $BUILD_LOG"
      good "$OPT_IMAGE built (linux/amd64)"
    fi
  fi
fi

# ------------------------------------------------------- 4. write .mcp.json ---

step "Writing MCP client configuration"

if [ "$OPT_DRY_RUN" -eq 1 ]; then
  detail "would write $MCP_JSON:"
  mcp_json_body | sed 's/^/      /'
  if [ "$OPT_APPROVE" -eq 1 ]; then
    detail "would pre-approve '$SERVER_NAME' in $TARGET_DIR/.claude/settings.local.json"
  fi
else
  mktmp "$TARGET_DIR/.mcp.json.tmp.XXXXXX" ||
    die "could not create a temporary file in $TARGET_DIR (is it writable?)"
  PAYLOAD=$MKTMP_PATH
  mcp_json_body >"$PAYLOAD"
  if json_upsert "$MCP_JSON" mcpServers "$PAYLOAD"; then
    report_upsert "updated the '$SERVER_NAME' server in" "$MCP_JSON"
  else
    die "could not write $MCP_JSON: ${JSON_UPSERT_ERROR:-unknown error}"
  fi

  if [ "$OPT_APPROVE" -eq 1 ]; then
    mkdir -p "$TARGET_DIR/.claude" 2>/dev/null || true
    if json_upsert "$TARGET_DIR/.claude/settings.local.json" enabled; then
      case $JSON_UPSERT_RESULT in
        replaced*)
          warn "$TARGET_DIR/.claude/settings.local.json was not valid JSON and has been replaced"
          warn "previous contents saved at ${JSON_UPSERT_RESULT#replaced }" ;;
        unchanged) detail "'$SERVER_NAME' is already pre-approved for Claude Code" ;;
        *) detail "pre-approved '$SERVER_NAME' in $TARGET_DIR/.claude/settings.local.json" ;;
      esac
    else
      warn "could not pre-approve the server: ${JSON_UPSERT_ERROR:-unknown error}"
      warn "approve it once from the client UI instead"
    fi
  fi
fi

# ------------------------------------------------------------- 5. smoke test --

smoke_env_run() {
  # Runs a command with exactly the environment .mcp.json installs, from the
  # repo root: with no roots configured the server treats its cwd as the only
  # allowed input root (docker_worker.allowed_input_roots).
  (
    cd "$REPO_DIR" &&
      DECOMP_MCP_EXECUTION_MODE=docker-worker \
        DECOMP_MCP_DOCKER_IMAGE="$OPT_IMAGE" \
        DECOMP_MCP_DOCKER_COMMAND="$DOCKER_BIN" \
        DECOMP_MCP_ALLOWED_INPUT_ROOTS="$EMIT_INPUT_ROOT" \
        DECOMP_MCP_HOST_OUTPUT_ROOT="$EMIT_OUTPUT_ROOT" \
        DECOMP_MCP_OUTPUT_ROOT='' \
        "$@"
  )
}

smoke_handshake() {
  local err="$LOG_DIR/handshake.log" rc=0
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"decomp-mcp-setup","version":"1"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' |
    smoke_env_run "$UV_BIN" run --frozen --project "$REPO_DIR" decomp-mcp >"$err" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ] || ! grep -q 'decompile_binary' "$err"; then
    printf '\n' >&2
    tail -20 "$err" >&2 || true
    die "the MCP server did not advertise decompile_binary. Log: $err"
  fi
  good "MCP handshake ok (decompile_binary, decompile_apk)"
}

smoke_full() {
  local sample="$LOG_DIR/hello"
  local out="$LOG_DIR/smoke.json" err="$LOG_DIR/smoke.log" rc=0 status artifact_dir

  # Synthesise the sample rather than relying on a checked-in binary:
  # build_hello_elf.py writes a tiny x86-64 ELF with stdlib only - no compiler
  # and no network needed. It lives in the run's log dir so nothing is clobbered.
  "$VENV_PY" "$REPO_DIR/tests/samples/build_hello_elf.py" "$sample" ||
    die "could not generate the smoke-test sample at $sample"
  # Leave a copy for manual experiments, but never overwrite a user's own file.
  if [ ! -e "$REPO_DIR/binaries/hello" ]; then
    if mkdir -p "$REPO_DIR/binaries" 2>/dev/null; then
      cp "$sample" "$REPO_DIR/binaries/hello" 2>/dev/null || true
    fi
  fi

  info "decompiling a generated sample through the Docker worker (~20s)"
  # --server-arg=VALUE, never --server-arg VALUE: argparse would read a value
  # starting with "-" as a new option.
  smoke_env_run "$UV_BIN" run --frozen --project "$REPO_DIR" \
    decomp-mcp-direct-smoke "$sample" --force --profile fast \
    --server-command "$UV_BIN" \
    --server-arg=run --server-arg=--frozen \
    --server-arg=--project "--server-arg=$REPO_DIR" \
    --server-arg=decomp-mcp >"$out" 2>"$err" || rc=$?

  # An engine payload of {"status":"failed"} is still a successful MCP call, so
  # the exit code alone is not a gate - read the status out of the response.
  status=""
  if [ -s "$out" ]; then
    status=$("$VENV_PY" -c 'import json,sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
print(d.get("status", "") if isinstance(d, dict) else "")' "$out" 2>/dev/null || true)
  fi

  case $status in
    ok | partial)
      artifact_dir=$("$VENV_PY" -c 'import json,sys
d = json.load(open(sys.argv[1]))
print(d.get("artifact_dir") or "")' "$out" 2>/dev/null || true)
      good "end-to-end decompile ok (status=$status)"
      if [ -n "$artifact_dir" ]; then detail "artifact: $artifact_dir"; fi
      ;;
    *)
      printf '\n%serror:%s the end-to-end decompile did not produce an artifact.\n' "$C_RED" "$C_RESET" >&2
      if [ -s "$out" ]; then
        "$VENV_PY" -c 'import json,sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if not isinstance(d, dict):
    sys.exit(0)
print("  status:", d.get("status"))
for w in (d.get("warnings") or [])[:3]:
    print("  warning:", w)
for s in (d.get("next_steps") or [])[:3]:
    print("  next:", s)
if d.get("artifact_id"):
    print("  logs:", str(d.get("artifact_dir")) + "/logs/runner.log")
    print("        ", str(d.get("artifact_dir")) + "/logs/ghidra.log")' "$out" >&2 || true
      fi
      if [ -s "$err" ]; then
        printf '  --- stderr (tail) ---\n' >&2
        tail -20 "$err" >&2 || true
      fi
      printf '  response: %s\n  stderr:   %s\n' "$out" "$err" >&2
      printf '  reproduce:\n' >&2
      printf '    cd %s && \\\n' "$REPO_DIR" >&2
      printf '    DECOMP_MCP_EXECUTION_MODE=docker-worker \\\n' >&2
      printf '    DECOMP_MCP_DOCKER_IMAGE=%s \\\n' "$OPT_IMAGE" >&2
      printf '    DECOMP_MCP_DOCKER_COMMAND=%s \\\n' "$DOCKER_BIN" >&2
      printf '    DECOMP_MCP_ALLOWED_INPUT_ROOTS=%s DECOMP_MCP_HOST_OUTPUT_ROOT=%s DECOMP_MCP_OUTPUT_ROOT= \\\n' \
        "$EMIT_INPUT_ROOT" "$EMIT_OUTPUT_ROOT" >&2
      printf '    %s run --frozen --project %s decomp-mcp-direct-smoke %s \\\n' "$UV_BIN" "$REPO_DIR" "$sample" >&2
      printf '      --force --profile fast --server-command %s \\\n' "$UV_BIN" >&2
      printf '      --server-arg=run --server-arg=--frozen --server-arg=--project \\\n' >&2
      printf '      "--server-arg=%s" --server-arg=decomp-mcp\n' "$REPO_DIR" >&2
      printf '  If the worker exited with code 125, check that %s is inside your\n' "$REPO_DIR" >&2
      printf '  container runtime file-sharing allowlist (Docker Desktop: Settings > Resources > File sharing).\n' >&2
      die "smoke test failed (exit $rc). $MCP_JSON was written; fix the above and re-run ./setup.sh"
      ;;
  esac
}

if [ "$OPT_SMOKE" != "none" ]; then
  step "Verifying the installation"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    detail "would run the $OPT_SMOKE smoke test"
  else
    smoke_handshake
    if [ "$OPT_SMOKE" = "full" ]; then smoke_full; fi
  fi
fi

# ------------------------------------------------ 6. optional global clients --

client_failed() {
  CLIENT_FAILED=1
  warn "$1"
}

write_json_client() {
  # write_json_client LABEL FILE STYLE PAYLOAD_FILE
  local label=$1 file=$2 style=$3 payload=$4 dir
  dir=$(dirname "$file")
  if ! mkdir -p "$dir" 2>/dev/null; then
    client_failed "could not create $dir for $label"
    return 1
  fi
  if json_upsert "$file" "$style" "$payload"; then
    report_upsert "registered '$SERVER_NAME' in" "$file"
  else
    client_failed "could not write $file: ${JSON_UPSERT_ERROR:-unknown error}"
    return 1
  fi
}

codex_decomp_state() {
  # 0 = present and already correct, 1 = absent, 2 = not valid TOML,
  # 3 = present but different from what we would write
  "$VENV_PY" - "$1" "$UV_BIN" "$REPO_DIR" "$OPT_IMAGE" "$DOCKER_BIN" \
    "$EMIT_INPUT_ROOT" "$EMIT_OUTPUT_ROOT" <<'PY'
import sys, tomllib

path, uv, repo, image, docker, in_root, out_root = sys.argv[1:8]

try:
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
except FileNotFoundError:
    raise SystemExit(1)
except (OSError, tomllib.TOMLDecodeError):
    raise SystemExit(2)

servers = data.get("mcp_servers")
if not isinstance(servers, dict) or "decomp" not in servers:
    raise SystemExit(1)

entry = servers["decomp"]
want_env = {
    "DECOMP_MCP_EXECUTION_MODE": "docker-worker",
    "DECOMP_MCP_DOCKER_IMAGE": image,
    "DECOMP_MCP_DOCKER_COMMAND": docker,
}
if in_root:
    want_env["DECOMP_MCP_ALLOWED_INPUT_ROOTS"] = in_root
if out_root:
    want_env["DECOMP_MCP_HOST_OUTPUT_ROOT"] = out_root

# Only command/args/env decide equivalence; a user-tuned timeout is theirs to keep.
same = (
    isinstance(entry, dict)
    and entry.get("command") == uv
    and entry.get("args") == ["run", "--frozen", "--project", repo, "decomp-mcp"]
    and entry.get("env") == want_env
)
raise SystemExit(0 if same else 3)
PY
}

codex_block() {
  printf '\n[mcp_servers.decomp]\ncommand = "%s"\nargs = ["run", "--frozen", "--project", "%s", "decomp-mcp"]\nstartup_timeout_sec = 30\ntool_timeout_sec = 3600\n\n[mcp_servers.decomp.env]\nDECOMP_MCP_EXECUTION_MODE = "docker-worker"\nDECOMP_MCP_DOCKER_IMAGE = "%s"\nDECOMP_MCP_DOCKER_COMMAND = "%s"\n' \
    "$UV_BIN" "$REPO_DIR" "$OPT_IMAGE" "$DOCKER_BIN"
  if [ -n "$EMIT_INPUT_ROOT" ]; then
    printf 'DECOMP_MCP_ALLOWED_INPUT_ROOTS = "%s"\n' "$EMIT_INPUT_ROOT"
  fi
  if [ -n "$EMIT_OUTPUT_ROOT" ]; then
    printf 'DECOMP_MCP_HOST_OUTPUT_ROOT = "%s"\n' "$EMIT_OUTPUT_ROOT"
  fi
}

write_codex_client() {
  local path="$HOME/.codex/config.toml" state=0 backup=""
  if ! mkdir -p "$HOME/.codex" 2>/dev/null; then
    client_failed "could not create $HOME/.codex"
    return 1
  fi
  if [ -f "$path" ]; then
    codex_decomp_state "$path" || state=$?
    case $state in
      0)
        good "$path already has an up-to-date [mcp_servers.decomp]"
        return 0 ;;
      2)
        client_failed "$path is not valid TOML; fix it before running --client=codex"
        return 1 ;;
      3)
        warn "$path already declares a different mcp_servers.decomp entry."
        warn "TOML forbids declaring it twice, so setup.sh will not touch the file."
        warn "Replace that entry by hand with:"
        codex_block >&2
        client_failed "left $path unchanged"
        return 1 ;;
    esac
    backup="$path.bak.$(timestamp).$$"
    cp -p "$path" "$backup" || { client_failed "could not back up $path"; return 1; }
  fi
  if ! codex_block >>"$path"; then
    client_failed "could not append to $path"
    return 1
  fi
  # A duplicate table would break every server in the user's config, so verify.
  if ! "$VENV_PY" -c 'import sys,tomllib; tomllib.load(open(sys.argv[1],"rb"))' "$path" 2>/dev/null; then
    if [ -n "$backup" ]; then
      cp -p "$backup" "$path" || true
      client_failed "appending to $path produced invalid TOML; restored from $backup"
    else
      rm -f "$path"
      client_failed "appending to $path produced invalid TOML; removed it"
    fi
    return 1
  fi
  good "appended [mcp_servers.decomp] to $path"
  if [ -n "$backup" ]; then detail "backup: $backup"; fi
}

if [ -n "$OPT_CLIENTS" ]; then
  step "Registering global client configurations"
  if [ "$OPT_DRY_RUN" -eq 1 ]; then
    printf '%s' "$OPT_CLIENTS" | while IFS= read -r client; do
      if [ -n "$client" ]; then detail "would register: $client"; fi
    done
  else
    if has_client codex; then
      write_codex_client || true
    fi
    if has_client opencode; then
      mktmp "${TMPDIR:-/tmp}/decomp-setup-oc.XXXXXX" || die "could not create a temporary file"
      OC_PAYLOAD=$MKTMP_PATH
      mcp_json_body >"$OC_PAYLOAD"
      write_json_client opencode \
        "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/opencode.json" opencode "$OC_PAYLOAD" || true
    fi
    if has_client claude-desktop; then
      case $(uname -s) in
        Darwin)
          # Claude Desktop spawns MCP servers from "/", so cwd-relative roots
          # would make the allowed input root the whole filesystem and the
          # artifact root an unwritable /decompiled. Pin both.
          CD_IN=${EMIT_INPUT_ROOT:-$TARGET_DIR}
          CD_OUT=${EMIT_OUTPUT_ROOT:-$TARGET_DIR/decompiled}
          mkdir -p "$CD_OUT" 2>/dev/null || true
          mktmp "${TMPDIR:-/tmp}/decomp-setup-cd.XXXXXX" || die "could not create a temporary file"
          CD_PAYLOAD=$MKTMP_PATH
          mcp_json_body "$CD_IN" "$CD_OUT" >"$CD_PAYLOAD"
          if write_json_client claude-desktop \
            "$HOME/Library/Application Support/Claude/claude_desktop_config.json" \
            mcpServers "$CD_PAYLOAD"; then
            detail "input root:  $CD_IN"
            detail "output root: $CD_OUT"
            detail "Claude Desktop cannot read local paths on its own; add a filesystem"
            detail "MCP server for $CD_OUT - see .mcp.claude-desktop.json.example"
          fi ;;
        *) client_failed "Claude Desktop's config location is unknown on $(uname -s); skipped" ;;
      esac
    fi
  fi
fi

# ------------------------------------------------------------------ summary ---

printf '\n'
if [ "$OPT_DRY_RUN" -eq 1 ]; then
  printf '%s%sDry run complete - nothing was written.%s\n\n' "$C_BOLD" "$C_YELLOW" "$C_RESET"
elif [ "$CLIENT_FAILED" -eq 1 ]; then
  printf '%s%sSetup finished, but a requested --client registration failed.%s\n\n' "$C_BOLD" "$C_YELLOW" "$C_RESET"
else
  printf '%s%sSetup complete.%s\n\n' "$C_BOLD" "$C_GREEN" "$C_RESET"
fi
if [ "$IMAGE_STALE" -eq 1 ]; then
  printf '  worker image  %s (linux/amd64, REUSED - the build could not reach the network)\n' "$OPT_IMAGE"
else
  printf '  worker image  %s (linux/amd64)\n' "$OPT_IMAGE"
fi
printf '  mcp config    %s\n' "$MCP_JSON"
printf '  server        %s run --frozen --project %s decomp-mcp\n' "$UV_BIN" "$REPO_DIR"
printf '  tools         decompile_binary (Ghidra, default) - decompile_apk (jadx)\n'
if [ "$OPT_DRY_RUN" -eq 0 ] && [ -n "$LOG_DIR" ] && [ -d "$LOG_DIR" ]; then
  printf '  logs          %s\n' "$LOG_DIR"
fi
printf '\n'
printf '  Start your client from %s and the %s server is available.\n' "$TARGET_DIR" "$SERVER_NAME"
if [ -n "$EMIT_INPUT_ROOT" ]; then
  printf '  Allowed input root: %s\n' "$EMIT_INPUT_ROOT"
else
  printf '  Binaries under that directory can be decompiled; artifacts land in ./decompiled.\n'
fi
printf '  To wire a different workspace: ./setup.sh --target /path/to/workspace --skip-build\n'
printf '\n'
printf '  %sIDA (decompile_ida) is host-only and is not configured here; see README.md.%s\n' "$C_DIM" "$C_RESET"
printf '\n'

if [ "$CLIENT_FAILED" -eq 1 ]; then exit 1; fi
