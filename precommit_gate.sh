#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_DIR="${1:-$HOME/adblock_tester}"
cd "$REPO_DIR"
chmod 0700 "$REPO_DIR"
if [[ -d "$REPO_DIR/tests" ]]; then
    chmod 0700 "$REPO_DIR/tests"
fi

python3 "$REPO_DIR/secret_scan.py" --repo "$REPO_DIR"
python3 -m py_compile \
  netprobe.py \
  adblock_tester.py \
  verify_manifest.py \
  secret_scan.py \
  tests/test_netprobe.py \
  tests/test_verify_manifest.py
python3 "$REPO_DIR/verify_manifest.py" --repo "$REPO_DIR"
python3 -m unittest discover -s tests -v
