#!/bin/sh
# One-screen project status: branch, plan, blocks, defects, ideas, worktrees.
set -eu
cd "$(git rev-parse --show-toplevel)"
main=main
branch=$(git symbolic-ref --short -q HEAD || git rev-parse --short HEAD)
echo "branch:    ${branch}"
echo "last:      $(git log -1 --format='%h %s (%cr)')"
echo "worktree:  $(git status --porcelain | wc -l) changed file(s)"
awk '/^```/              { f = !f; next }
     f                  { next }
     /^## Block [0-9]/ && !s { s = substr($0, 4) }
     /^- \[/            { c[substr($0, 4, 1)]++ }
     END { printf "plan:      %s | done %d, doing %d, todo %d, blocked %d\n",
                  (s ? s : "no open block"), c["x"], c["~"], c[" "], c["!"] }' PLAN.md
grep -E '^- \[(~|!| )\] [0-9]' PLAN.md | cut -c1-110 | sed 's/^/           /' || true
echo "blocks:"
for b in $(git for-each-ref --sort=refname --format='%(refname:short)' 'refs/heads/block/'); do
    n=${b#block/}
    tasks=$(git rev-list --count "$(git merge-base "$main" "$b")..$b")
    if git log --format=%s "$main" | grep -q "^block $n: "; then
        state="landed on $main"
    else
        state="open"
    fi
    printf '           %-10s %s, %s commit(s)\n' "$b" "$state" "$tasks"
done
echo "defects:   $(grep -cE '^## D-[0-9]+ \[ \]' DEFECTS.md || true) open"
echo "ideas:     $(grep -cE '^## IDEA-[0-9]+ \[ \]' IDEAS.md || true) waiting"
echo "worktrees: $(( $(git worktree list | wc -l) - 1 ))"
git worktree list | tail -n +2 | sed 's/^/           /'
