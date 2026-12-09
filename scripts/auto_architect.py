#!/usr/bin/env python3
"""Auto-Architect discovery and safe non-destructive scaffolding (stdlib only)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _guardian_core import atomic_write_text, sha256_bytes  # noqa: E402

REQUIRED_DIRS: tuple[tuple[str, int], ...] = (
    ("config", 0o700),
    ("scripts", 0o700),
    ("templates", 0o700),
    ("templates/python", 0o700),
    ("templates/shell", 0o700),
    ("templates/github", 0o700),
    ("tests", 0o700),
    ("reports", 0o700),
)

STARTER_FILES: tuple[tuple[str, str, int], ...] = (
    (
        ".gitignore",
        "__pycache__/\n*.py[cod]\n.pytest_cache/\n.venv-ci/\nreports/*.json\n.tmp_guardian_*\n",
        0o600,
    ),
    (
        "README.md",
        "# adblock_tester\n\nTermux network privacy, DNS/AdBlock verification, and repository guardian suite.\n",
        0o600,
    ),
    (
        "templates/python/module_starter.py",
        "#!/usr/bin/env python3\n\"\"\"Starter Python module template.\"\"\"\n\nfrom __future__ import annotations\n\n\ndef run_check() -> bool:\n    return True\n",
        0o600,
    ),
    (
        "templates/shell/script_starter.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\numask 077\n\nprintf 'STARTER_SCRIPT_OK\\n'\n",
        0o700,
    ),
    (
        "templates/github/precheck.yml",
        "name: Precheck Guardian\n\non:\n  push:\n    branches: [\"main\"]\n  pull_request:\n    branches: [\"main\"]\n\npermissions:\n  contents: read\n\njobs:\n  guardian:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with:\n          python-version: \"3.13\"\n      - run: python3 -m unittest discover -s tests -v\n",
        0o600,
    ),
)


def plan_and_apply(repo_root: Path, apply: bool) -> dict[str, Any]:
    root = repo_root.resolve()
    missing_dirs: list[str] = []
    planned_creations: list[str] = []
    skipped_existing: list[str] = []
    generated_records: list[dict[str, Any]] = []

    for rel_dir, mode in REQUIRED_DIRS:
        dpath = root / rel_dir
        if not dpath.exists():
            missing_dirs.append(rel_dir)
            if apply:
                dpath.mkdir(parents=True, exist_ok=True)
                dpath.chmod(mode)

    for rel_file, template_text, mode in STARTER_FILES:
        fpath = root / rel_file
        if fpath.exists() or fpath.is_symlink():
            skipped_existing.append(rel_file)
            continue
        planned_creations.append(rel_file)
        if apply:
            wrote = atomic_write_text(fpath, template_text, mode=mode, overwrite=False)
            if wrote:
                generated_records.append(
                    {
                        "path": rel_file,
                        "mode": oct(mode),
                        "sha256": sha256_bytes(template_text.encode("utf-8")),
                    }
                )

    build_manifest_path = root / "reports" / "build_manifest.json"
    manifest_payload: dict[str, Any] = {}
    if build_manifest_path.exists() and build_manifest_path.is_file():
        manifest_payload = json.loads(build_manifest_path.read_text(encoding="utf-8"))

    existing_entries: list[dict[str, Any]] = list(manifest_payload.get("generated_files", []))
    by_path = {entry["path"]: entry for entry in existing_entries if "path" in entry}
    for rec in generated_records:
        by_path[rec["path"]] = rec

    if apply:
        updated_manifest = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "repo": str(root),
            "generated_files": [by_path[k] for k in sorted(by_path)],
        }
        atomic_write_text(
            build_manifest_path,
            json.dumps(updated_manifest, indent=2, sort_keys=True) + "\n",
            mode=0o600,
            overwrite=True,
        )

    return {
        "mode": "apply" if apply else "dry-run",
        "missing_dirs": missing_dirs,
        "planned_creations": planned_creations,
        "skipped_existing": skipped_existing,
        "generated_count": len(generated_records),
        "build_manifest": str(build_manifest_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auto-Architect missing file discovery and scaffolding")
    parser.add_argument("--repo", default=str(SCRIPT_DIR.parent), help="Target repository root")
    parser.add_argument("--dry-run", action="store_true", help="Preview missing directories and files without writing")
    parser.add_argument("--apply", action="store_true", help="Create missing directories/files and record build manifest")
    args = parser.parse_args(argv)

    if args.apply and args.dry_run:
        sys.stderr.write("ERROR: Choose either --dry-run or --apply, not both.\n")
        return 2

    repo_root = Path(args.repo).resolve()
    summary = plan_and_apply(repo_root, apply=bool(args.apply))
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
