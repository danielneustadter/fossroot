# Packaging & installation

How Fossroot ships on each platform, what's automated, and what remains to
publish. The `packaging/` tree holds all format definitions; CI
(`.github/workflows/package.yml`) builds and smoke-tests every artifact on
every push, and `release.yml` attaches them to tagged releases.

A note on trust, because it matters more for this tool than most: every
package format below ships the **same single binary** built from this repo:
no format adds patches, and none of them bundle certificates.

## Windows (.exe)

Each Windows architecture (x86_64, arm64) ships **two exes** on
[Releases](https://github.com/danielneustadter/fossroot/releases), each with a
`.sha256` alongside. Both are portable (no installer) and built from the same
code:

| File | Use it for |
|---|---|
| `fossroot-<version>-windows-<arch>.exe` | The app. Double-click for the GUI. It is a GUI-subsystem program, so `cmd` and PowerShell do not wait for it and cannot see its exit code; from an interactive shell it refuses to prompt and points you to `--yes` or the CLI exe. |
| `fossroot-cli-<version>-windows-<arch>.exe` | Terminals, scripts, Intune, scheduled tasks. A console-subsystem build: the shell waits, output and prompts work, exit codes are reliable. |

`fossroot-cli` exists **only on Windows**. On macOS and Linux the single
`fossroot` binary is already a normal console program that also opens the GUI.
To build it: `cargo build --release --features fossroot/cli-bin` produces
`target/release/fossroot-cli.exe` next to `fossroot.exe` (with
`--target <triple>`, under `target/<triple>/release/`, as in CI).

Machine-wide (`--machine`) changes need an Administrator shell, or the GUI's
**Relaunch as admin**. Per-user installs need no admin, but Windows shows one
security prompt per new root CA; click **Yes**.

The exes are not yet Authenticode-signed, so SmartScreen may show "Windows
protected your PC" on first run: **More info**, then **Run anyway**. Signing
and winget are on the roadmap.

## macOS (.dmg / .zip)

`Fossroot-<version>-macos-universal.dmg` (Apple Silicon + Intel in one
binary). Drag `Fossroot.app` to Applications. Built by
`packaging/macos/build-app.sh`, which wraps the binary in a bundle with the
icon and `Info.plist`, **ad-hoc code-signs** it (required for arm64 binaries
to launch at all), and produces the `.dmg` and `.zip`.

Not notarized yet, so Gatekeeper blocks the first launch. On macOS 15+ use
**System Settings > Privacy & Security > Open Anyway** (Control-click > Open
no longer bypasses it on Sequoia); on macOS 14 and earlier, Control-click >
Open. Or run `xattr -dr com.apple.quarantine /Applications/Fossroot.app`. The bundled
binary is also the CLI: `Fossroot.app/Contents/MacOS/fossroot status`.
`--machine` needs `sudo`; the GUI uses the native administrator prompt.

To sign with a Developer ID instead: `SIGN_IDENTITY="Developer ID
Application: ..." bash packaging/macos/build-app.sh`, then notarize the dmg with
`xcrun notarytool`. Homebrew cask follows notarization.

## Linux

On Linux the trust-store write is system-wide (`update-ca-certificates` /
`update-ca-trust`), so `install`/`remove` need `sudo` regardless of how
Fossroot was installed (the GUI prompts via polkit); `status` and `export`
never do. Artifacts are built for x86_64 and aarch64.

Supported trust-store layouts:

| Distro family | Anchor directory | Rebuild command |
|---|---|---|
| Debian / Ubuntu | `/usr/local/share/ca-certificates` | `update-ca-certificates` |
| Fedora / RHEL | `/etc/pki/ca-trust/source/anchors` | `update-ca-trust` |
| openSUSE | `/etc/pki/trust/anchors` | `update-ca-certificates` |
| Arch | `/etc/ca-certificates/trust-source/anchors` | `update-ca-trust` |

Firefox and Chrome/Chromium on Linux use their own NSS databases, not this
store; use `fossroot export` and import there (see the README).

### AppImage (any distro, recommended)

Download `Fossroot-<version>-<arch>.AppImage` (`<arch>` is `x86_64` or
`aarch64`), verify the checksum against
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

When the GUI relaunches itself under `pkexec` for a system install, it only
uses `$APPIMAGE` if it is running from inside `$APPDIR` and that file is a
regular file owned by you or root; otherwise it refuses to elevate.

### Debian / Ubuntu (.deb)

```bash
sudo apt install ./fossroot_<version>-1_<arch>.deb
```

`<arch>` uses Debian names: `amd64` or `arm64` (for example
`fossroot_0.4.0-1_amd64.deb`; the `-1` is the package revision cargo-deb
adds). From `cargo deb`; config lives in `crates/fossroot/Cargo.toml`
(`[package.metadata.deb]`). Installs the binary, desktop entry, icons,
AppStream metainfo, bash/zsh/fish completions, and man pages
(`man fossroot`). Depends on `ca-certificates` for `update-ca-certificates`.

### Fedora / RHEL (.rpm)

```bash
sudo dnf install ./fossroot-<version>-1.<arch>.rpm
```

`<arch>` is `x86_64` or `aarch64` (for example
`fossroot-0.4.0-1.x86_64.rpm`). From `cargo generate-rpm`; config in the same Cargo.toml. Same contents as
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

### Snap (scaffold)

`packaging/snap/snapcraft.yaml`. Blocked on process, not code: writing the
system trust store requires **classic confinement**, and classic snaps need a
manual review by the Snap Store team before publication. Build locally with
`snapcraft` if you have LXD.

### Flatpak (scaffold, and a poor fit)

`packaging/flatpak/com.fossroot.Fossroot.yml`. Flatpak's sandbox cannot
write the host trust store (Fossroot's entire job), so a flatpak'd build
would be limited to read-only `status`/`export`. The manifest exists so the
door is open if a sandbox-compatible trust path (e.g. a p11-kit portal) ever
materializes; until then, prefer the AppImage.

### Gentoo (scaffold)

`packaging/gentoo/app-crypt/fossroot/fossroot-9999.ebuild`, written to
Gentoo conventions (cargo + git-r3 eclasses, live ebuild) but **untested on
real Gentoo hardware**. Publishing target: the GURU overlay.

## Maintainer cheat-sheet

| Task | Command |
|---|---|
| Rebuild all Linux artifacts locally (on Linux) | `cargo build --release -p fossroot`, generate completions and man pages into `target/gen/` (see the completions/man row below; deb and rpm include them), then `bash packaging/appimage/build-appimage.sh && cargo deb -p fossroot --no-build && cargo generate-rpm -p crates/fossroot` |
| Build both Windows exes locally (on Windows) | `cargo build --release -p fossroot --features fossroot/cli-bin` (gives `fossroot.exe` and `fossroot-cli.exe`) |
| Build the macOS app/dmg locally (on macOS) | `cargo build --release -p fossroot && bash packaging/macos/build-app.sh` |
| Regenerate completions/man pages | `fossroot completions <shell>` / `fossroot man --out DIR` (also run by CI into `target/gen/`) |
| Regenerate icons | see `assets/icon/README.md` |
| Validate desktop/metainfo | `desktop-file-validate` + `appstreamcli validate` (run in CI) |
| Cut a release | bump `version` in `Cargo.toml`, `flake.nix`, and the metainfo `<releases>`; add a `CHANGELOG.md` section; push a `vX.Y.Z` tag (it must equal all three versions or `release.yml` stops). Once every platform build is green, the publish job attests every file and creates the release from the changelog with all artifacts and checksums |
