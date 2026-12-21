#!/usr/bin/env bash
# Cross-build the local Windows test kit on macOS with LLVM-MinGW on PATH.
set -euo pipefail
cd "$(dirname "$0")/../.."

target=aarch64-pc-windows-gnullvm
for tool in aarch64-w64-mingw32-clang aarch64-w64-mingw32-windres aarch64-w64-mingw32-dlltool llvm-ar zip unzip; do
  command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done
export CARGO_TARGET_DIR="$PWD/target/windows"
CC_aarch64_pc_windows_gnullvm=$(command -v aarch64-w64-mingw32-clang)
AR_aarch64_pc_windows_gnullvm=$(command -v llvm-ar)
export CC_aarch64_pc_windows_gnullvm AR_aarch64_pc_windows_gnullvm
export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER="$CC_aarch64_pc_windows_gnullvm"
# Use a common profile for both binaries to keep the test build small.
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_PANIC=abort
cargo build --locked --release --target "$target" --manifest-path desktop/Cargo.toml
cargo build --locked --release --target "$target" --features testing --bin fake-controller

bin="$CARGO_TARGET_DIR/$target/release"
out="$PWD/desktop/target/release/bundle/windows"
name=UniFi-Proxy-Server-Windows-arm64-Test.zip
mkdir -p "$out"
stage=$(mktemp -d "$out/.package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cp "$bin/unifi-proxy-server.exe" "$bin/WebView2Loader.dll" "$bin/fake-controller.exe" LICENSE-MIT "$stage/"
for file in START.txt Token-Test.cmd; do
  awk '{sub(/\r$/, ""); printf "%s\r\n", $0}' "testing/windows/$file" > "$stage/$file"
done
(
  cd "$stage"
  zip -q -X "$name" unifi-proxy-server.exe WebView2Loader.dll fake-controller.exe START.txt Token-Test.cmd LICENSE-MIT
  unzip -tq "$name"
  shasum -a 256 "$name" > "$name.sha256"
  mv "$name" "$name.sha256" "$out/"
)
echo "$out/$name"
