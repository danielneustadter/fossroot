# Packaging & installation

How Fossroot ships on each platform, what's automated, and what remains to
publish. The `packaging/` tree holds all format definitions; CI
(`.github/workflows/package.yml`) builds and smoke-tests every artifact on
every push, and `release.yml` attaches them to tagged releases.

A note on trust, because it matters more for this tool than most: every
package format below ships the **same single binary** built from this repo —
no format adds patches, and none of them bundle certificates.

## Windows (.exe)

`fossroot-<version>-windows-x86_64.exe` and `-arm64.exe` from
[Releases](https://github.com/danielneustadter/fossroot/releases), each with a
`.sha256` alongside. Portable: no installer. Double-click for the GUI; from a
terminal it is the CLI (`fossroot.exe status`). Machine-wide (`--machine`)
changes need an Administrator shell, or the GUI's **Relaunch as admin**.

The exe is not yet Authenticode-signed, so SmartScreen may show "unknown
publisher" on first run — *More info → Run anyway*. Signing and winget are on
the roadmap.

## macOS (.dmg / .zip)

`Fossroot-<version>-macos-universal.dmg` (Apple Silicon + Intel in one
binary). Drag `Fossroot.app` to Applications. Built by
`packaging/macos/build-app.sh`, which wraps the binary in a bundle with the
icon and `Info.plist`, **ad-hoc code-signs** it (required for arm64 binaries
to launch at all), and produces the `.dmg` and `.zip`.

Not notarized yet, so Gatekeeper asks once: right-click → Open, or
`xattr -dr com.apple.quarantine /Applications/Fossroot.app`. The bundled
binary is also the CLI: `Fossroot.app/Contents/MacOS/fossroot status`.
`--machine` needs `sudo`; the GUI uses the native administrator prompt.

To sign with a Developer ID instead: `SIGN_IDENTITY="Developer ID
Application: …" bash packaging/macos/build-app.sh`, then notarize the dmg with
`xcrun notarytool`. Homebrew cask follows notarization.

## Linux

On Linux the trust-store write is system-wide (`update-ca-certificates` /
`update-ca-trust`), so `install`/`remove` need `sudo` regardless of how
Fossroot was installed (the GUI prompts via polkit); `status` and `export`
never do. Artifacts are built for x86_64 and aarch64.

### AppImage (any distro) — recommended

Download `Fossroot-<version>-<arch>.AppImage`, verify the checksum against
`SHA256SUMS.linux-<arch>`, then:

```bash
chmod +x Fossroot-*.AppImage
./Fossroot-*.AppImage status          # read-only report
sudo ./Fossroot-*.AppImage install    # system trust store needs root
```

Built by `packaging/appimage/build-appimage.sh` on ubuntu-22.04 (old glibc
floor). The AppImage bundles only the Fossroot binary plus desktop
integration; it uses the system's X11/OpenGL like any desktop program. No
FUSE? Run with `--appimage-extract-and-run`.

### Debian / Ubuntu (.deb)

```bash
sudo apt install ./fossroot_<version>_<arch>.deb
```

From `cargo deb`; config lives in `crates/fossroot/Cargo.toml`
(`[package.metadata.deb]`). Installs the binary, desktop entry, icons,
AppStream metainfo, bash/zsh/fish completions, and man pages
(`man fossroot`). Depends on `ca-certificates` for `update-ca-certificates`.

### Fedora / RHEL (.rpm)

```bash
sudo dnf install ./fossroot-<version>-1.<arch>.rpm
```

From `cargo generate-rpm`; config in the same Cargo.toml. Same contents as
the deb. Depends on `ca-certificates` for `update-ca-trust`.

### Arch Linux (AUR)

`packaging/aur/` contains a buildable `fossroot-git` PKGBUILD (builds from
`main`):

```bash
git clone https://github.com/danielneustadter/fossroot
cd fossroot/packaging/aur && makepkg -si
```

**To publish:** push PKGBUILD + .SRCINFO to `ssh://aur@aur.archlinux.org/fossroot-git.git`
(regenerate `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO` first).

### Nix

The repo root is a flake:

```bash
nix run github:danielneustadter/fossroot -- status
nix profile install github:danielneustadter/fossroot
```

Uses `cargoLock.lockFile` (no vendor-hash bookkeeping). CI runs
`nix flake check` + `nix build`. **To publish:** upstream to nixpkgs as
`pkgs/by-name/fo/fossroot`.

### Snap — scaffold

`packaging/snap/snapcraft.yaml`. Blocked on process, not code: writing the
system trust store requires **classic confinement**, and classic snaps need a
manual review by the Snap Store team before publication. Build locally with
`snapcraft` if you have LXD.

### Flatpak — scaffold, and a poor fit

`packaging/flatpak/com.fossroot.Fossroot.yml`. Flatpak's sandbox cannot
write the host trust store — Fossroot's entire job — so a flatpak'd build
would be limited to read-only `status`/`export`. The manifest exists so the
door is open if a sandbox-compatible trust path (e.g. a p11-kit portal) ever
materializes; until then, prefer the AppImage.

### Gentoo — scaffold

`packaging/gentoo/app-crypt/fossroot/fossroot-9999.ebuild`, written to
Gentoo conventions (cargo + git-r3 eclasses, live ebuild) but **untested on
real Gentoo hardware**. Publishing target: the GURU overlay.

## Maintainer cheat-sheet

| Task | Command |
|---|---|
| Rebuild all Linux artifacts locally (on Linux) | `cargo build --release -p fossroot && bash packaging/appimage/build-appimage.sh && cargo deb -p fossroot --no-build && cargo generate-rpm -p crates/fossroot` |
| Build the macOS app/dmg locally (on macOS) | `cargo build --release -p fossroot && bash packaging/macos/build-app.sh` |
| Regenerate completions/man pages | `fossroot completions <shell>` / `fossroot man --out DIR` (also run by CI into `target/gen/`) |
| Regenerate icons | see `assets/icon/README.md` |
| Validate desktop/metainfo | `desktop-file-validate` + `appstreamcli validate` (run in CI) |
| Cut a release | bump `version` in `Cargo.toml`, `flake.nix`, and the metainfo `<releases>`; add a `CHANGELOG.md` section; push a `v*` tag — `release.yml` creates the release from the changelog and attaches every artifact + checksums |
