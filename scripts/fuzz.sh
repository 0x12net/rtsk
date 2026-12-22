#!/bin/sh
# Usage: scripts/fuzz.sh <target> [seconds]
#   Runs one cargo-fuzz target of fuzz/ (nightly, cargo-fuzz) for `seconds`
#   (default 600) on one core, after writing the seed corpora into
#   fuzz/corpus/ (git-ignored). No sanitizer: the parsers are safe Rust,
#   so bounds and overflow checks catch what AddressSanitizer would, and
#   the targets run about three times faster. Targets: record snapshot manifest mqtt ws
#   datagram sync sub. A crash leaves its input in fuzz/artifacts/<target>/; replay
#   it with `cargo +nightly fuzz run <target> <file>` in the repository root.
#   Not part of check.sh, which only checks that the targets compile.
set -eu
cd "$(git rev-parse --show-toplevel)"
targets="record snapshot manifest mqtt ws datagram sync sub"
target=${1:-}
seconds=${2:-600}
case " $targets " in
    *" $target "*) ;;
    *) echo "usage: scripts/fuzz.sh <$(echo "$targets" | tr ' ' '|')> [seconds]" >&2; exit 2 ;;
esac
export CARGO_INCREMENTAL=0
(cd fuzz && cargo run -q --example seeds corpus >/dev/null)
exec cargo +nightly fuzz run --sanitizer none "$target" -- -max_total_time="$seconds" -print_final_stats=1
