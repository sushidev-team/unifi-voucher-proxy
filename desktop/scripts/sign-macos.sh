#!/bin/bash
# Runs only on an ephemeral macOS runner. Never echo command traces or tool errors.
set -euo pipefail
set +x
umask 077
export -n MAC_P12 MAC_P12_PASSWORD ASC_KEY_BASE64
node desktop/scripts/release.mjs version >/dev/null
[[ "$ARCH" == aarch64 || "$ARCH" == x86_64 ]]
[[ -n "$MAC_P12" && -n "$MAC_P12_PASSWORD" && -n "$ASC_KEY_BASE64" ]]
[[ "$ASC_KEY_ID" =~ ^[A-Z0-9]+$ && "$ASC_ISSUER" =~ ^[a-fA-F0-9-]+$ && "$APPLE_TEAM" =~ ^[A-Z0-9]{10}$ ]]
work=$(mktemp -d "$RUNNER_TEMP/proxy.XXXXXX")
chain="$work/signing.keychain-db"
cleanup() {
  security delete-keychain "$chain" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
app="UniFi Proxy Server.app"
binary="$app/Contents/MacOS/unifi-proxy-server"
[[ -f "$binary" && ! -L "$binary" ]]
[[ "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == dev.sushidev.unifi-proxy-server ]]
[[ "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" == "$VERSION" ]]
[[ "$(lipo -archs "$binary")" == "${ARCH/aarch64/arm64}" ]]
# No helpers, frameworks or linked files are expected in this Rust-only bundle.
[[ -z "$(find "$app" -type l -print -quit)" ]]
p12="$MAC_P12"
password="$MAC_P12_PASSWORD"
asc="$ASC_KEY_BASE64"
unset MAC_P12 MAC_P12_PASSWORD ASC_KEY_BASE64
printf '%s' "$p12" | base64 -D > "$work/identity.p12"
printf '%s' "$asc" | base64 -D > "$work/AuthKey.p8"
unset p12 asc
pass=$(openssl rand -hex 32)
security create-keychain -p "$pass" "$chain"
security unlock-keychain -p "$pass" "$chain"
security import "$work/identity.p12" -k "$chain" -P "$password" -T /usr/bin/codesign >/dev/null 2>&1
unset password
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$chain" >/dev/null 2>&1
unset pass
identity=$(security find-identity -v -p codesigning "$chain" | awk -v team="($APPLE_TEAM)" '/Developer ID Application:/ && index($0,team){print $2}')
[[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]]
codesign --force --keychain "$chain" --sign "$identity" --timestamp --options runtime "$app"
codesign --verify --strict --deep "$app"
ditto -c -k --keepParent "$app" "$work/notary.zip"
xcrun notarytool submit "$work/notary.zip" --key "$work/AuthKey.p8" --key-id "$ASC_KEY_ID" \
  --issuer "$ASC_ISSUER" --wait --output-format json > "$work/status.json" 2>/dev/null
[[ "$(plutil -extract status raw "$work/status.json")" == Accepted ]]
xcrun stapler staple "$app"
xcrun stapler validate "$app"
codesign --verify --strict --deep "$app"
spctl --assess --type execute "$app"
mkdir -p packages
COPYFILE_DISABLE=1 tar -czf "packages/unifi-proxy-server-darwin-$ARCH-$VERSION.app.tar.gz" "$app"
