#!/bin/sh
# Local release-mode builds. Never tag, upload or install the result.
set -eu
cd "$(git rev-parse --show-toplevel)"
export CARGO_INCREMENTAL=0
RTSK_REVISION=$(git rev-parse --short=12 HEAD)
if test -n "$(git status --porcelain --untracked-files=normal)"; then
    RTSK_REVISION=$RTSK_REVISION-dirty
fi
export RTSK_REVISION
rustc --version
case "${1:-native}" in
    native)
        cargo build --locked --release -p rtsk-node -p rtsk-bench
        target/release/rtsk version
        sha256sum target/release/rtsk target/release/rtsk-bench
        ;;
    arm64)
        target=aarch64-unknown-linux-musl
        RUSTFLAGS="-C linker=rust-lld" cargo build --locked --release --target "$target" \
            -p rtsk-core -p rtsk-node --features blake3/pure
        sha256sum "target/$target/release/rtsk"
        ;;
    *) echo "usage: scripts/build.sh [native|arm64]" >&2; exit 2 ;;
esac
