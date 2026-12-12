#!/usr/bin/env bash
# Build Fossroot-<version>-<arch>.AppImage from a release binary.
#
# Usage:  packaging/appimage/build-appimage.sh [path-to-fossroot-binary]
#   ARCH=x86_64|aarch64   target arch label (default x86_64)
#   OUT_DIR=dir           output directory (default <repo>/dist)
#   APPIMAGETOOL=path     use an existing appimagetool instead of downloading
#   TOOLS_DIR=dir         where pinned build tools are cached (default <OUT_DIR>/.tools)
#
# The AppImage bundles only the fossroot binary plus desktop integration
# (desktop entry, icons, AppStream metainfo). Fossroot links against the
# system's X11/OpenGL stack like any desktop binary; everything else is
# statically linked by the Rust toolchain. Build on the oldest supported
# distro (CI uses ubuntu-22.04) so the glibc requirement stays low.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
arch="${ARCH:-x86_64}"
appid="com.fossroot.Fossroot"

bin="${1:-$repo/target/release/fossroot}"
if [[ ! -x "$bin" ]]; then
  echo "error: fossroot binary not found at $bin (build with: cargo build --release)" >&2
  exit 1
fi

# Version from the workspace manifest: no need to execute the binary, which
# may be for a foreign arch.
version="$(grep -m1 '^version' "$repo/Cargo.toml" | cut -d'"' -f2)"

out="${OUT_DIR:-$repo/dist}"
appdir="$out/AppDir"
rm -rf "$appdir"
mkdir -p "$out" "$appdir/usr/bin" "$appdir/usr/share/applications" \
  "$appdir/usr/share/metainfo" "$appdir/usr/share/icons/hicolor/scalable/apps"

cp "$bin" "$appdir/usr/bin/fossroot"
cp "$repo/packaging/linux/$appid.desktop" "$appdir/usr/share/applications/"
cp "$repo/packaging/linux/$appid.metainfo.xml" "$appdir/usr/share/metainfo/"
cp "$repo/assets/icon/fossroot.svg" "$appdir/usr/share/icons/hicolor/scalable/apps/$appid.svg"
for s in 16 24 32 48 64 128 256 512; do
  mkdir -p "$appdir/usr/share/icons/hicolor/${s}x${s}/apps"
  cp "$repo/assets/icon/fossroot-$s.png" "$appdir/usr/share/icons/hicolor/${s}x${s}/apps/$appid.png"
done

# AppDir top-level conventions: AppRun entry point, desktop file, icon.
ln -sf usr/bin/fossroot "$appdir/AppRun"
cp "$repo/packaging/linux/$appid.desktop" "$appdir/"
cp "$repo/assets/icon/fossroot-256.png" "$appdir/$appid.png"
ln -sf "$appid.png" "$appdir/.DirIcon"

# Build tools are downloaded from fixed release URLs and checked against
# pinned SHA-256s before anything is executed or embedded. Bumping a version
# means updating the URL and the hashes together (the GitHub release page
# lists each asset's sha256 digest).
#
#   appimagetool 1.9.1   https://github.com/AppImage/appimagetool/releases/tag/1.9.1
#   type2-runtime        https://github.com/AppImage/type2-runtime/releases/tag/20251108
#     (the runtime is the ELF stub prepended to every AppImage; without
#     --runtime-file appimagetool would fetch the moving "continuous" build)
appimagetool_url="https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-$arch.AppImage"
runtime_url="https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-$arch"
case "$arch" in
  x86_64)
    appimagetool_sha256="ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
    runtime_sha256="2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d"
    ;;
  aarch64)
    appimagetool_sha256="f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158"
    runtime_sha256="00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444"
    ;;
  *)
    echo "error: unsupported ARCH '$arch' (x86_64 or aarch64)" >&2
    exit 1
    ;;
esac

tools="${TOOLS_DIR:-$out/.tools}"
mkdir -p "$tools"

# fetch_verified URL SHA256 DEST: download unless DEST already matches, then
# refuse to continue unless the hash matches.
fetch_verified() {
  local url="$1" sha="$2" dest="$3"
  if [[ ! -f "$dest" ]] || ! echo "$sha  $dest" | sha256sum -c --status -; then
    rm -f "$dest"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$dest.part" "$url"
    if ! echo "$sha  $dest.part" | sha256sum -c --status -; then
      echo "error: SHA-256 mismatch for $url" >&2
      echo "  expected $sha" >&2
      echo "  got      $(sha256sum "$dest.part" | cut -d' ' -f1)" >&2
      rm -f "$dest.part"
      exit 1
    fi
    mv "$dest.part" "$dest"
  fi
}

runtime="$tools/runtime-$arch"
fetch_verified "$runtime_url" "$runtime_sha256" "$runtime"

# appimagetool: use $APPIMAGETOOL, then PATH, then the pinned download.
tool="${APPIMAGETOOL:-}"
if [[ -z "$tool" ]] && command -v appimagetool >/dev/null 2>&1; then
  tool="$(command -v appimagetool)"
fi
if [[ -z "$tool" ]]; then
  # appimagetool runs on the build host, so it must match the host arch.
  tool="$tools/appimagetool-$arch.AppImage"
  fetch_verified "$appimagetool_url" "$appimagetool_sha256" "$tool"
  chmod +x "$tool"
fi

# --appimage-extract-and-run avoids a FUSE requirement on CI runners.
target="$out/Fossroot-$version-$arch.AppImage"
ARCH="$arch" "$tool" --appimage-extract-and-run --no-appstream \
  --runtime-file "$runtime" "$appdir" "$target"

(cd "$out" && sha256sum "$(basename "$target")") | tee "$target.sha256"
echo "built: $target"
