#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_DIR="${1:-$(git rev-parse --show-toplevel)}"
cd "$REPO_DIR"

HOOKS_DIR="$(git rev-parse --git-path hooks)"
mkdir -p "$HOOKS_DIR"
chmod 0700 "$HOOKS_DIR"

HOOK_PATH="$HOOKS_DIR/pre-push"
TMP_HOOK="$(mktemp "$HOOKS_DIR/.tmp_pre-push.XXXXXX")"
trap 'rm -f "$TMP_HOOK"' EXIT

cat << 'HOOKEOF' > "$TMP_HOOK"
#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

branch="$(git rev-parse --abbrev-ref HEAD)"
if [[ -z "$branch" || "$branch" == "HEAD" ]]; then
    printf 'PRE-PUSH BLOCKED: Detached HEAD is not allowed.\n' >&2
    exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
    printf 'PRE-PUSH BLOCKED: Working tree is dirty or has untracked files.\n' >&2
    git status --short >&2
    exit 1
fi

GATE_SCRIPT="$REPO_ROOT/precommit_gate.sh"
if [[ -L "$GATE_SCRIPT" || ! -f "$GATE_SCRIPT" || ! -x "$GATE_SCRIPT" ]]; then
    printf 'PRE-PUSH BLOCKED: Missing or non-executable %s\n' "$GATE_SCRIPT" >&2
    exit 1
fi

"$GATE_SCRIPT" "$REPO_ROOT"

if [[ -n "$(git status --porcelain)" ]]; then
    printf 'PRE-PUSH BLOCKED: Gate execution modified working tree.\n' >&2
    git status --short >&2
    exit 1
fi

printf 'PRE_PUSH_GATE_OK (%s)\n' "$branch"
HOOKEOF

chmod 0700 "$TMP_HOOK"
mv -f "$TMP_HOOK" "$HOOK_PATH"
chmod 0700 "$HOOK_PATH"
printf 'INSTALLED_HOOK: %s\n' "$HOOK_PATH"
