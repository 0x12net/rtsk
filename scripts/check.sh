#!/bin/sh
# Usage: scripts/check.sh [--quick | --heavy]
#   --quick  cargo fmt --check, all tests, the stand's own test, a type
#            check of fuzz/, lint. Inner loop, end of a task.
#   default  + clippy -D warnings. Before a commit.
#   --heavy  + heavy simulator tests (#[ignore], release build, long).
#            Before closing a block that changes the core or the simulator.
# Stand runs are named by the task that needs them (stand/README.md).
set -eu
cd "$(git rev-parse --show-toplevel)"
mode=${1:-}
case "$mode" in
    "" | --quick | --heavy) ;;
    *) echo "usage: scripts/check.sh [--quick | --heavy]" >&2; exit 2 ;;
esac
# No incremental cache: it grows to many gigabytes and the disk is limited.
export CARGO_INCREMENTAL=0

run() {   # quiet on success, full output on failure
    out=$("$@" 2>&1) || { echo "$out" >&2; echo "check: failed: $*" >&2; exit 1; }
}
run cargo fmt --all --check
if [ "$mode" != "--quick" ]; then
    run cargo clippy --workspace --all-targets -- -D warnings
fi
run cargo test --workspace
run python3 stand/scenario_test.py
# fuzz/ is a workspace of its own, which the commands above do not see.
run cargo check --manifest-path fuzz/Cargo.toml --lib --bins --examples --locked
python3 scripts/lint.py
if [ "$mode" = "--heavy" ]; then
    run cargo test --release -p rtsk-sim -- --ignored --test-threads=1
fi
echo "check: ok${mode:+ ($mode)}"
