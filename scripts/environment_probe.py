#!/usr/bin/env python3
"""Environment DNA probe for Termux, Android, and POSIX CLI tooling (stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _guardian_core import atomic_write_text, resolve_scratch_base  # noqa: E402

COMMANDS_TO_CHECK: tuple[str, ...] = (
    "python3",
    "git",
    "gh",
    "bash",
    "shellcheck",
    "pytest",
    "rg",
    "jq",
)


def _probe_git_version(repo_root: Path) -> str | None:
    if not shutil.which("git"):
        return None
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "--version"],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    return None


def _probe_gnu_assumptions() -> list[str]:
    notes: list[str] = []
    prefix = os.environ.get("PREFIX", "").strip()
    if prefix or Path("/data/data/com.termux").exists():
        notes.append("Termux environment detected: avoid hardcoded /usr/bin or /bin paths; prefer $PREFIX/bin and ${TMPDIR:-$PREFIX/tmp}.")
        notes.append("BusyBox/Toybox or Termux userland may differ from GNU coreutils flags; keep Python stdlib or POSIX shell portable.")
    return notes


def collect_environment_report(repo_root: Path) -> dict[str, Any]:
    prefix = os.environ.get("PREFIX", "").strip()
    is_termux = bool(prefix) or Path("/data/data/com.termux").exists()
    android_markers = {
        "ANDROID_ROOT": bool(os.environ.get("ANDROID_ROOT", "").strip()),
        "ANDROID_DATA": bool(os.environ.get("ANDROID_DATA", "").strip()),
        "TERMUX_VERSION": os.environ.get("TERMUX_VERSION", "").strip() or None,
    }
    commands = {cmd: shutil.which(cmd) for cmd in COMMANDS_TO_CHECK}
    missing_optional = [cmd for cmd, path in commands.items() if path is None and cmd not in ("python3", "git")]
    missing_core = [cmd for cmd in ("python3", "git") if commands.get(cmd) is None]

    return {
        "repo": str(repo_root.resolve()),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "git_version": _probe_git_version(repo_root),
        },
        "runtime": {
            "is_termux": is_termux,
            "prefix": prefix or None,
            "scratch_base": str(resolve_scratch_base()),
            "android_markers": android_markers,
        },
        "commands": commands,
        "missing_core_commands": missing_core,
        "missing_optional_commands": missing_optional,
        "gnu_compatibility_notes": _probe_gnu_assumptions(),
        "setup_plan": [
            "Ensure TMPDIR or PREFIX/tmp exists with mode 0700 and umask 077 before staging files.",
            "Run Python stdlib unit tests via 'python3 -m unittest discover -s tests -v' when pytest is absent.",
            "Install optional linters/tools (such as shellcheck) only if needed and explicitly approved.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Environment DNA probe for Precheck Guardian")
    parser.add_argument("--repo", default=str(SCRIPT_DIR.parent), help="Target repository root")
    parser.add_argument("--dry-run", action="store_true", help="Print probe summary without writing report file")
    parser.add_argument("--apply", action="store_true", help="Write reports/environment_probe.json")
    args = parser.parse_args(argv)

    if args.apply and args.dry_run:
        sys.stderr.write("ERROR: Choose either --dry-run or --apply, not both.\n")
        return 2

    repo_root = Path(args.repo).resolve()
    report = collect_environment_report(repo_root)
    report_path = repo_root / "reports" / "environment_probe.json"

    if args.apply:
        atomic_write_text(report_path, json.dumps(report, indent=2, sort_keys=True) + "\n", mode=0o600, overwrite=True)
        print(f"ENV_PROBE_WRITTEN: {report_path} (termux={report['runtime']['is_termux']})")
    else:
        print(f"ENV_PROBE_DRY_RUN: termux={report['runtime']['is_termux']} python={report['platform']['python_version']} scratch={report['runtime']['scratch_base']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
