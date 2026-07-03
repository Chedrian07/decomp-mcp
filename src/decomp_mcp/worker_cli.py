from __future__ import annotations

import json
import sys

from .logging_config import configure_logging


def main() -> None:
    configure_logging()
    try:
        payload = json.load(sys.stdin)
        engine = payload.pop("engine", "ghidra")

        if engine == "jadx":
            from .jadx_runner import JadxRunner
            from .models import JadxRequest

            result = JadxRunner().decompile(JadxRequest(**payload))
        elif engine == "ghidra":
            from .ghidra_runner import GhidraRunner
            from .models import DecompileRequest

            result = GhidraRunner().decompile(DecompileRequest(**payload))
        else:
            raise ValueError(f"unknown engine: {engine!r}")

        json.dump(result, sys.stdout)
        sys.stdout.write("\n")
    except Exception as exc:
        json.dump(
            {
                "status": "failed",
                "engine": None,
                "artifact_id": None,
                "artifact_dir": None,
                "manifest_path": None,
                "index_path": None,
                "binary_sha256": "",
                "cache_hit": False,
                "stats": {},
                "warnings": [str(exc)],
                "next_steps": [
                    "The worker rejected the request before decompiling. Check the warnings field "
                    "for the cause (usually a bad path or unknown engine)."
                ],
                "highlights": [],
                "debug": {
                    "container_artifact_dir": None,
                    "container_manifest_path": None,
                    "container_index_path": None,
                },
            },
            sys.stdout,
        )
        sys.stdout.write("\n")
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
