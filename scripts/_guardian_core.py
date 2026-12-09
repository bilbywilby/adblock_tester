#!/usr/bin/env python3
"""Core atomic file, scratch-path, and hashing helpers (stdlib only)."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path


def resolve_scratch_base() -> Path:
    env_tmp = os.environ.get("TMPDIR", "").strip()
    if env_tmp:
        return Path(env_tmp)
    prefix = os.environ.get("PREFIX", "").strip()
    if prefix:
        return Path(prefix) / "tmp"
    return Path("/data/data/com.termux/files/usr/tmp")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_text(
    target: Path,
    content: str,
    *,
    mode: int = 0o600,
    overwrite: bool = True,
) -> bool:
    if not overwrite and (target.exists() or target.is_symlink()):
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_guardian_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        encoded = content.encode("utf-8")
        os.write(fd, encoded)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        return True
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
