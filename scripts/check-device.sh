#!/bin/sh
# Hardware smoke test. Use the actual device to validate its native binary.
set -eu
cd "$(git rev-parse --show-toplevel)"
test "$(uname -m)" = aarch64 || { echo "This check requires an ARM64 host" >&2; exit 1; }
binary=${RTSK_BIN:-"$PWD/target/release/rtsk"}
binary=$(realpath "$binary")
uname -srmo
"$binary" version
sha256sum "$binary"
exec python3 rtsk-node/tests/network.py "$binary"
