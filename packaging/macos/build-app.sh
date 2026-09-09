#!/usr/bin/env bash
# Build Fossroot.app, a .dmg, and a .zip from a release binary (macOS only).
#
# Usage:  packaging/macos/build-app.sh [path-to-fossroot-binary]
#   OUT_DIR=dir        output directory (default <repo>/dist)
#   ARCH_LABEL=label   artifact name suffix (default: universal)
#   SIGN_IDENTITY=id   codesign identity (default "-" = ad-hoc). Ad-hoc signing
#                      is required for arm64 binaries to launch at all; a
#                      Developer ID identity + notarization removes the
#                      Gatekeeper "unidentified developer" prompt.
#
# The bundle wraps the single fossroot binary — the same one the CLI uses:
#   Fossroot.app/Contents/MacOS/fossroot status
# works from a terminal exactly like the bare binary.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
bin="${1:-$repo/target/release/fossroot}"
if [[ ! -x "$bin" ]]; then
  echo "error: fossroot binary not found at $bin (build with: cargo build --release)" >&2
  exit 1
fi

version="$(grep -m1 '^version' "$repo/Cargo.toml" | cut -d'"' -f2)"
arch_label="${ARCH_LABEL:-universal}"
out="${OUT_DIR:-$repo/dist}"
app="$out/Fossroot.app"
identity="${SIGN_IDENTITY:--}"

rm -rf "$app"
mkdir -p "$out" "$app/Contents/MacOS" "$app/Contents/Resources"

# --- icon: hicolor PNGs -> .icns via iconutil ------------------------------
iconset="$out/Fossroot.iconset"
rm -rf "$iconset"
mkdir -p "$iconset"
cp "$repo/assets/icon/fossroot-16.png"  "$iconset/icon_16x16.png"
cp "$repo/assets/icon/fossroot-32.png"  "$iconset/icon_16x16@2x.png"
cp "$repo/assets/icon/fossroot-32.png"  "$iconset/icon_32x32.png"
cp "$repo/assets/icon/fossroot-64.png"  "$iconset/icon_32x32@2x.png"
cp "$repo/assets/icon/fossroot-128.png" "$iconset/icon_128x128.png"
cp "$repo/assets/icon/fossroot-256.png" "$iconset/icon_128x128@2x.png"
cp "$repo/assets/icon/fossroot-256.png" "$iconset/icon_256x256.png"
cp "$repo/assets/icon/fossroot-512.png" "$iconset/icon_256x256@2x.png"
cp "$repo/assets/icon/fossroot-512.png" "$iconset/icon_512x512.png"
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Fossroot.icns"
rm -rf "$iconset"

# --- bundle ------------------------------------------------------------------
cp "$bin" "$app/Contents/MacOS/fossroot"
chmod 755 "$app/Contents/MacOS/fossroot"
sed "s/@VERSION@/$version/g" "$here/Info.plist" > "$app/Contents/Info.plist"
printf 'APPL????' > "$app/Contents/PkgInfo"

# --- sign --------------------------------------------------------------------
codesign --force --sign "$identity" --timestamp=none --options runtime \
  --identifier com.fossroot.Fossroot "$app" 2>/dev/null \
  || codesign --force --sign "$identity" --identifier com.fossroot.Fossroot "$app"
codesign --verify --deep --strict "$app"

# --- archives ----------------------------------------------------------------
zip_path="$out/Fossroot-$version-macos-$arch_label.zip"
dmg_path="$out/Fossroot-$version-macos-$arch_label.dmg"
rm -f "$zip_path" "$dmg_path"

# ditto keeps resource forks/xattrs and produces a Finder-compatible zip.
ditto -c -k --keepParent "$app" "$zip_path"

staging="$out/dmg-staging"
rm -rf "$staging"
mkdir -p "$staging"
cp -R "$app" "$staging/"
ln -s /Applications "$staging/Applications"
cat > "$staging/README.txt" <<EOF
Fossroot $version — open-source DoD PKI trust store manager
https://github.com/danielneustadter/fossroot

Drag Fossroot.app to Applications, then open it.

This build is not notarized with Apple. On first launch macOS may say the
app is from an unidentified developer: right-click (Control-click)
Fossroot.app, choose Open, and confirm. Or from a terminal:
  xattr -dr com.apple.quarantine /Applications/Fossroot.app

Command line: /Applications/Fossroot.app/Contents/MacOS/fossroot status
EOF
hdiutil create -volname "Fossroot $version" -srcfolder "$staging" -ov -format UDZO "$dmg_path" >/dev/null
rm -rf "$staging"

(cd "$out" && shasum -a 256 "$(basename "$zip_path")" "$(basename "$dmg_path")" | tee SHA256SUMS.macos)
echo "built: $app"
echo "built: $zip_path"
echo "built: $dmg_path"
