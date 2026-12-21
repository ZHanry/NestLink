#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/build/wasm}"
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}"
export AR_wasm32_unknown_unknown="${AR_wasm32_unknown_unknown:-llvm-ar}"
[[ $(wasm-bindgen --version) == 'wasm-bindgen 0.2.129' ]]
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path browser-login/Cargo.toml
wasm-bindgen --target web --no-typescript --out-name winlogin --out-dir build/login \
    "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/nestlink_logon.wasm"
python3 -B browser-login/notices.py
