#!/bin/sh
# Compile test_flare.rs to test_flare.wasm.
#
# Requires rustc with the wasm32-unknown-unknown target installed:
#   rustup target add wasm32-unknown-unknown
#
# This script is run manually when test_flare.rs changes. The compiled
# test_flare.wasm is checked into the repo so the test suite does not
# depend on rustc being installed.

set -e

cd "$(dirname "$0")"

rustc \
    --target wasm32-unknown-unknown \
    --crate-type cdylib \
    -O \
    test_flare.rs \
    -o test_flare.wasm

rustc \
    --target wasm32-unknown-unknown \
    --crate-type cdylib \
    -O \
    test_flare_hook.rs \
    -o test_flare_hook.wasm

echo "built test_flare.wasm ($(wc -c < test_flare.wasm) bytes)"
echo "built test_flare_hook.wasm ($(wc -c < test_flare_hook.wasm) bytes)"
