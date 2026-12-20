#!/bin/sh
# After every edit: rustfmt the file and lint it. No compilation, milliseconds.
# Exit code 2 sends the problems back to the agent.
set -u
file=$(jq -r '.tool_input.file_path // empty')
case "$file" in
    "" | */.local/* | */CLAUDE.local.md | */settings.local.json) exit 0 ;;
esac
dir=$(dirname "$file")
[ -d "$dir" ] || exit 0
root=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null) || exit 0
[ -f "$root/scripts/lint.py" ] || exit 0
case "$file" in
    "$root"/*) ;;
    *) exit 0 ;;
esac
case "$file" in
    *.rs) out=$(rustfmt --edition 2024 "$file" 2>&1) || { echo "$out" | head -5 >&2; exit 2; } ;;
esac
cd "$root" && python3 scripts/lint.py "$file" || exit 2
