#!/usr/bin/env python3
"""Zero-dependency verifier for MANIFEST.sha256 with permission and digest gates."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path

EXCLUDED_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache", ".venv-ci"})
HEX_SHA256_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")


def _mode_bits(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _check_dir_permissions(root: Path, directory: Path, errors: list[str]) -> None:
    mode = _mode_bits(directory)
    if mode != 0o700:
        errors.append(f"DIR_PERM:{directory.relative_to(root).as_posix() or '.'}:mode={oct(mode)} expected=0o700")


def _check_file_permissions(root: Path, file_path: Path, errors: list[str]) -> None:
    mode = _mode_bits(file_path)
    if mode not in (0o600, 0o700):
        errors.append(f"FILE_PERM:{file_path.relative_to(root).as_posix()}:mode={oct(mode)} expected=0o600|0o700")


def _is_safe_relative_path(rel_str: str) -> bool:
    if not rel_str or rel_str.startswith("/") or "\\" in rel_str:
        return False
    parts = rel_str.split("/")
    return not any(part in ("", ".", "..") for part in parts)


def _resolve_within_root(root: Path, rel_str: str) -> Path | None:
    current = root
    parts = rel_str.split("/")
    for idx, part in enumerate(parts):
        candidate = current / part
        if candidate.is_symlink():
            return None
        if idx < len(parts) - 1:
            if not candidate.is_dir():
                return None
            current = candidate
        else:
            if not candidate.is_file():
                return None
            current = candidate
    resolved = current.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return None
    return resolved


def _collect_expected_files(root: Path, errors: list[str]) -> set[str]:
    expected: set[str] = set()
    _check_dir_permissions(root, root, errors)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        cur_dir = Path(dirpath)
        for dname in dirnames:
            dpath = cur_dir / dname
            if dpath.is_symlink():
                errors.append(f"SYMLINK_DIR:{dpath.relative_to(root).as_posix()}")
                continue
            _check_dir_permissions(root, dpath, errors)
        for fn in sorted(filenames):
            if fn == "MANIFEST.sha256":
                continue
            fpath = cur_dir / fn
            if fpath.is_symlink():
                errors.append(f"SYMLINK_FILE:{fpath.relative_to(root).as_posix()}")
                continue
            if not fpath.is_file():
                continue
            _check_file_permissions(root, fpath, errors)
            expected.add(fpath.relative_to(root).as_posix())
    return expected


def verify_manifest(repo_dir: Path, manifest_name: str = "MANIFEST.sha256") -> tuple[bool, list[str]]:
    errors: list[str] = []
    root = repo_dir.resolve()
    if not root.is_dir():
        return False, [f"MISSING_REPO_DIR:{root}"]

    manifest_path = root / manifest_name
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return False, [f"MISSING_MANIFEST:{manifest_path}"]

    _check_file_permissions(root, manifest_path, errors)
    expected_files = _collect_expected_files(root, errors)

    raw_text = manifest_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    lines = [line for line in raw_text.split("\n") if line != ""]
    seen_rels: set[str] = set()

    for line_no, line in enumerate(lines, start=1):
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"MALFORMED_LINE:{line_no}")
            continue
        digest_hex, rel_str = parts[0], parts[1]
        if not HEX_SHA256_RE.match(digest_hex):
            errors.append(f"BAD_DIGEST_FORMAT:{line_no}:{rel_str}")
            continue
        if rel_str == manifest_name or not _is_safe_relative_path(rel_str):
            errors.append(f"UNSAFE_PATH:{line_no}:{rel_str}")
            continue
        if rel_str in seen_rels:
            errors.append(f"DUPLICATE_ENTRY:{line_no}:{rel_str}")
            continue
        seen_rels.add(rel_str)

        target = _resolve_within_root(root, rel_str)
        if target is None:
            errors.append(f"MISSING_OR_ESCAPED_TARGET:{line_no}:{rel_str}")
            continue

        normalized_bytes = target.read_bytes().replace(b"\r\n", b"\n")
        actual_hex = hashlib.sha256(normalized_bytes).hexdigest()
        if not hmac.compare_digest(actual_hex, digest_hex):
            errors.append(f"DIGEST_MISMATCH:{line_no}:{rel_str}")

    missing_from_manifest = sorted(expected_files - seen_rels)
    for rel in missing_from_manifest:
        errors.append(f"UNMANIFESTED_FILE:{rel}")

    extra_in_manifest = sorted(seen_rels - expected_files)
    for rel in extra_in_manifest:
        errors.append(f"STALE_MANIFEST_ENTRY:{rel}")

    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify MANIFEST.sha256 integrity and POSIX permissions.")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent), help="Target repository root")
    parser.add_argument("--manifest", default="MANIFEST.sha256", help="Manifest filename inside repository root")
    args = parser.parse_args(argv)

    ok, errors = verify_manifest(Path(args.repo), manifest_name=args.manifest)
    if ok:
        print("MANIFEST_VERIFY_OK")
        return 0
    for err in errors:
        sys.stderr.write(f"ERROR: {err}\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
