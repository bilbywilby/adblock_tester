#!/usr/bin/env python3
"""Zero-dependency secret and high-entropy token scanner for Git tracked files."""

from __future__ import annotations

import argparse
import math
import re
import subprocess
import sys
from pathlib import Path

MAX_FILE_BYTES: int = 1_048_576
HIGH_ENTROPY_THRESHOLD: float = 4.5
MIN_TOKEN_LEN: int = 20

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b")),
    ("GITHUB_FINE_GRAINED_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,255}\b")),
    (
        "GENERIC_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|private[_-]?key)\b\s*[:=]\s*["']([^"'\s]{8,256})["']"""
        ),
    ),
)

CANDIDATE_TOKEN_RE: re.Pattern[str] = re.compile(r"\b[A-Za-z0-9+/=_-]{20,256}\b")
PLACEHOLDER_RE: re.Pattern[str] = re.compile(
    r"(?i)(?:example|sample|dummy|fake|mock|test|changeme|placeholder|redacted|your[_-]?)"
)
HEX_ONLY_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]+$")


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def _git_tracked_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [entry for entry in raw.split("\x00") if entry]


def scan_text(rel_path: str, text: str, entropy_threshold: float = HIGH_ENTROPY_THRESHOLD) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_val = match.group(1) if match.lastindex else match.group(0)
                if PLACEHOLDER_RE.search(matched_val):
                    continue
                findings.append(f"SECRET_PATTERN:{rule_name}:{rel_path}:{line_no}")

        for match in CANDIDATE_TOKEN_RE.finditer(line):
            token = match.group(0)
            if len(token) < MIN_TOKEN_LEN:
                continue
            if HEX_ONLY_RE.match(token) and len(token) in (32, 40, 64):
                continue
            if PLACEHOLDER_RE.search(token):
                continue
            ent = shannon_entropy(token)
            if ent >= entropy_threshold:
                findings.append(f"HIGH_ENTROPY:{ent:.2f}:{rel_path}:{line_no}:{token[:8]}...")

    return findings


def scan_tracked_files(
    repo_dir: Path,
    max_bytes: int = MAX_FILE_BYTES,
    entropy_threshold: float = HIGH_ENTROPY_THRESHOLD,
) -> tuple[bool, list[str]]:
    root = repo_dir.resolve()
    findings: list[str] = []
    tracked = _git_tracked_files(root)

    for rel_str in sorted(tracked):
        fpath = root / rel_str
        if fpath.is_symlink() or not fpath.is_file():
            continue
        size = fpath.stat().st_size
        if size > max_bytes:
            continue
        raw_bytes = fpath.read_bytes()
        if b"\x00" in raw_bytes:
            continue
        text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n")
        findings.extend(scan_text(rel_str, text, entropy_threshold=entropy_threshold))

    return len(findings) == 0, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan Git tracked files for secrets and high-entropy strings.")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent), help="Target Git repository root")
    parser.add_argument("--max-bytes", type=int, default=MAX_FILE_BYTES, help="Skip tracked files larger than N bytes")
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=HIGH_ENTROPY_THRESHOLD,
        help="Shannon entropy threshold (bits/char)",
    )
    args = parser.parse_args(argv)

    ok, findings = scan_tracked_files(
        Path(args.repo),
        max_bytes=args.max_bytes,
        entropy_threshold=args.entropy_threshold,
    )
    if ok:
        print("SECRET_SCAN_OK")
        return 0
    for item in findings:
        sys.stderr.write(f"FINDING: {item}\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
