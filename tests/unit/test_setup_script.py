from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest


SETUP_SH = Path("setup.sh").resolve()


def run_setup(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/bin/bash", str(SETUP_SH), *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        check=False,
    )


def print_config(*args: str, cwd: Path | None = None) -> dict:
    completed = run_setup("--print-config", *args, cwd=cwd)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_setup_script_is_committed_executable() -> None:
    assert SETUP_SH.is_file()
    assert os.access(SETUP_SH, os.X_OK), "setup.sh must be executable for `git clone && ./setup.sh`"


def test_setup_script_parses_under_bash() -> None:
    completed = subprocess.run(
        ["/bin/bash", "-n", str(SETUP_SH)], text=True, capture_output=True, check=False
    )
    assert completed.returncode == 0, completed.stderr


SHELLCHECK_REFERENCE = (0, 11)


def _shellcheck_version() -> tuple[int, ...] | None:
    exe = shutil.which("shellcheck")
    if exe is None:
        return None
    out = subprocess.run([exe, "--version"], text=True, capture_output=True, check=False).stdout
    found = re.search(r"^version:\s*v?(\d+(?:\.\d+)*)", out, re.MULTILINE)
    return tuple(int(part) for part in found.group(1).split(".")) if found else None


@pytest.mark.skipif(
    (_shellcheck_version() or (0,)) < SHELLCHECK_REFERENCE,
    reason=f"needs shellcheck >= {'.'.join(map(str, SHELLCHECK_REFERENCE))}",
)
def test_setup_script_passes_shellcheck() -> None:
    # There is no CI, so this is the only thing that lints setup.sh. Findings
    # differ between shellcheck releases - 0.10 reports SC2015 where 0.11 does
    # not - so older versions are skipped rather than failing the suite.
    # The reference run is:
    #   docker run --rm -v "$PWD:/mnt" -w /mnt koalaman/shellcheck:v0.11.0 -S style setup.sh
    completed = subprocess.run(
        ["shellcheck", "-S", "style", str(SETUP_SH)], text=True, capture_output=True, check=False
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_setup_script_avoids_bash4_only_constructs() -> None:
    # macOS ships /bin/bash 3.2 and a BSD userland, so these must never appear.
    # shellcheck cannot catch them: it accepts all of them in bash dialect.
    banned = {
        "declare -A": r"\bdeclare\s+-A\b",
        "mapfile/readarray": r"\b(mapfile|readarray)\b",
        "${var,,} case conversion": r"\$\{[A-Za-z_][A-Za-z0-9_]*(,,|\^\^)",
        "sed -i": r"\bsed\s+-i\b",
        "date -d": r"\bdate\s+-d\b",
        "GNU timeout": r"^\s*timeout\s+\d",
    }
    code = "\n".join(
        line for line in SETUP_SH.read_text().splitlines() if not line.lstrip().startswith("#")
    )
    for label, pattern in banned.items():
        assert not re.search(pattern, code, re.MULTILINE), (
            f"{label} is not available on bash 3.2 / BSD userland"
        )


def test_help_works_without_prerequisites() -> None:
    completed = run_setup("--help")
    assert completed.returncode == 0
    assert "--target" in completed.stdout
    assert "--skip-build" in completed.stdout


def test_help_survives_being_run_by_posix_sh() -> None:
    completed = subprocess.run(
        ["/bin/sh", str(SETUP_SH), "--help"], text=True, capture_output=True, check=False
    )
    assert completed.returncode == 0, completed.stderr


def test_unknown_flag_exits_with_usage_code() -> None:
    completed = run_setup("--definitely-not-a-flag")
    assert completed.returncode == 2
    assert "unknown option" in completed.stderr


def test_invalid_smoke_mode_exits_with_usage_code() -> None:
    completed = run_setup("--smoke=bogus")
    assert completed.returncode == 2


def test_skip_build_and_rebuild_are_mutually_exclusive() -> None:
    completed = run_setup("--skip-build", "--rebuild")
    assert completed.returncode == 2


def test_print_config_emits_the_expected_server() -> None:
    config = print_config()
    assert list(config["mcpServers"]) == ["decomp"]

    server = config["mcpServers"]["decomp"]
    assert server["args"][:3] == ["run", "--frozen", "--project"]
    assert server["args"][4] == "decomp-mcp"

    project = Path(server["args"][3])
    assert project.is_absolute()
    assert (project / "pyproject.toml").is_file()
    assert project == SETUP_SH.parent


def test_print_config_pins_ghidra_docker_worker_defaults() -> None:
    env = print_config()["mcpServers"]["decomp"]["env"]
    assert env["DECOMP_MCP_EXECUTION_MODE"] == "docker-worker"
    assert env["DECOMP_MCP_DOCKER_IMAGE"] == "decomp-mcp:0.1.0"
    # Empty means "fall back to the client's launch cwd" and neutralises any
    # stale export in the user's shell profile.
    assert env["DECOMP_MCP_ALLOWED_INPUT_ROOTS"] == ""
    assert env["DECOMP_MCP_HOST_OUTPUT_ROOT"] == ""
    assert env["DECOMP_MCP_OUTPUT_ROOT"] == ""


def test_print_config_honours_image_override() -> None:
    config = print_config("--image=decomp-mcp:test")
    assert config["mcpServers"]["decomp"]["env"]["DECOMP_MCP_DOCKER_IMAGE"] == "decomp-mcp:test"


def test_print_config_never_configures_ida() -> None:
    completed = run_setup("--print-config")
    assert "ida" not in completed.stdout.lower()


def test_print_config_writes_nothing(tmp_path: Path) -> None:
    completed = run_setup("--print-config", cwd=tmp_path)
    assert completed.returncode == 0
    assert list(tmp_path.iterdir()) == []


def test_config_stays_valid_json_for_awkward_repo_paths(tmp_path: Path) -> None:
    repo = SETUP_SH.parent
    weird = tmp_path / 'dir with "quotes" and spaces'
    weird.mkdir()
    shutil.copy2(SETUP_SH, weird / "setup.sh")
    for name in ("pyproject.toml", "Dockerfile"):
        shutil.copy2(repo / name, weird / name)

    completed = subprocess.run(
        ["/bin/bash", str(weird / "setup.sh"), "--print-config"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    config = json.loads(completed.stdout)
    assert config["mcpServers"]["decomp"]["args"][3] == str(weird)


def test_refuses_to_run_outside_the_checkout(tmp_path: Path) -> None:
    stray = tmp_path / "setup.sh"
    shutil.copy2(SETUP_SH, stray)
    completed = subprocess.run(
        ["/bin/bash", str(stray), "--dry-run"], text=True, capture_output=True, check=False
    )
    assert completed.returncode == 1
    assert "decomp-mcp checkout" in completed.stderr


def test_target_directory_must_exist(tmp_path: Path) -> None:
    completed = run_setup("--dry-run", f"--target={tmp_path / 'nope'}")
    assert completed.returncode == 1
    assert "does not exist" in completed.stderr


def test_unknown_client_is_rejected() -> None:
    completed = run_setup("--client=nonesuch")
    assert completed.returncode == 2
    assert "codex" in completed.stderr


def test_help_and_parser_agree_on_flags() -> None:
    help_text = run_setup("--help").stdout
    source = SETUP_SH.read_text()
    parser_block = source.split("argument parse --", 1)[1].split("setup_colors", 1)[0]

    documented = set(re.findall(r"^\s{2}(-[-\w]+(?:, --[-\w]+)?)", help_text, re.MULTILINE))
    documented = {flag for entry in documented for flag in entry.split(", ")}
    accepted = set(re.findall(r"(--[a-z][-a-z]*)\)", parser_block)) | set(
        re.findall(r"(--[a-z][-a-z]*)=\*\)", parser_block)
    )
    accepted.discard("--")

    assert accepted - documented == set(), "parser accepts flags --help does not document"
    assert documented - accepted - {"-n", "-h", "--help", "--dry-run"} == set(), (
        "--help documents flags the parser does not accept"
    )


def test_no_env_prefix_on_a_pipeline() -> None:
    # `A=B cmd | other` scopes A to cmd only, which silently breaks installers.
    source = SETUP_SH.read_text()
    assert not re.search(r"^\s*(?:if !? ?)?[A-Z_]+=\S+ curl[^\n|]*\|", source, re.MULTILINE)


def test_posix_mode_guard_does_not_re_exec() -> None:
    # An exported SHELLOPTS survives exec, so a re-exec here loops forever.
    source = SETUP_SH.read_text()
    guard = source.split("set -euo pipefail", 1)[0]
    assert "set +o posix" in guard
    assert "exec bash" in guard  # the BASH_VERSION guard is still allowed to re-exec
    assert guard.count("exec bash") == 1


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is required for --dry-run")
def test_dry_run_writes_no_config(tmp_path: Path) -> None:
    completed = run_setup("--dry-run", "--skip-build", "--smoke=none", f"--target={tmp_path}")
    assert completed.returncode == 0, completed.stderr
    assert not (tmp_path / ".mcp.json").exists()
    assert "Dry run complete" in completed.stdout


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is required for --dry-run")
@pytest.mark.parametrize(
    "flags",
    [
        ["--dry-run"],
        ["--dry-run", "--smoke=none"],
        ["--dry-run", "--skip-build"],
        ["--dry-run", "--skip-build", "--smoke=none"],
        ["--dry-run", "--skip-build", "--smoke=none", "--client=codex"],
    ],
)
def test_step_counter_never_overflows(tmp_path: Path, flags: list[str]) -> None:
    completed = run_setup(*flags, f"--target={tmp_path}", "--no-color")
    assert completed.returncode == 0, completed.stderr
    steps = re.findall(r"^\[(\d+)/(\d+)\]", completed.stdout, re.MULTILINE)
    assert steps, completed.stdout
    assert steps[-1][0] == steps[-1][1], f"{flags} ended at [{steps[-1][0]}/{steps[-1][1]}]"


def test_print_config_honours_pinned_roots(tmp_path: Path) -> None:
    out_root = tmp_path / "out"
    env = print_config(f"--input-root={tmp_path}", f"--output-root={out_root}")["mcpServers"][
        "decomp"
    ]["env"]
    # Roots are resolved with `cd -P`, so compare against the real path.
    assert env["DECOMP_MCP_ALLOWED_INPUT_ROOTS"] == str(tmp_path.resolve())
    assert env["DECOMP_MCP_HOST_OUTPUT_ROOT"] == str(out_root.resolve())


def test_nonexistent_input_root_is_rejected(tmp_path: Path) -> None:
    completed = run_setup("--dry-run", f"--input-root={tmp_path / 'nope'}")
    assert completed.returncode == 1
    assert "does not exist" in completed.stderr


FAKE_DOCKER = """#!/bin/sh
# A docker CLI with no buildx plugin, i.e. the legacy builder.
case "$1 $2" in
  "version --format") echo "29.4.0"; exit 0 ;;
  "info --format") echo "x86_64"; exit 0 ;;
  "image inspect") echo "amd64/linux"; exit 0 ;;
  "buildx version") echo "docker: unknown command: docker buildx" >&2; exit 1 ;;
esac
if [ "$1" = "build" ]; then
  for arg in "$@"; do
    case $arg in
      --progress*) echo "unknown flag: --progress" >&2; exit 125 ;;
    esac
  done
  echo "Step 1/2 : FROM scratch"
  echo "Successfully built deadbeef"
  exit 0
fi
exit 0
"""


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is required for a build run")
def test_build_omits_progress_flag_without_buildx(tmp_path: Path) -> None:
    # A CLI without the buildx plugin rejects --progress, which is a BuildKit
    # flag. The legacy builder still honours --platform, so the build must run.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(FAKE_DOCKER)
    fake.chmod(0o755)

    target = tmp_path / "target"
    target.mkdir()
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
    completed = subprocess.run(
        ["/bin/bash", str(SETUP_SH), "--no-color", "--smoke=none", f"--target={target}"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert "unknown flag: --progress" not in completed.stdout + completed.stderr
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert (target / ".mcp.json").is_file()
