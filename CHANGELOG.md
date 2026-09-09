# Changelog

All notable changes to Fossroot. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [0.3.0] — 2026-09-09

Fossroot is now a focused, cross-platform InstallRoot replacement: one
binary, three operating systems, native packages for each.

### Added
- **macOS app bundle.** Releases ship `Fossroot.app` as a universal
  (Apple Silicon + Intel) `.dmg` and `.zip`, ad-hoc signed so it launches on
  arm64 Macs. The binary inside the bundle doubles as the CLI.
- **Machine-wide installs from the GUI on macOS and Linux.** "Install →
  System keychain" / "Install" now prompt for an administrator password using
  the OS's own dialog (`osascript` on macOS, `pkexec` on Linux) and run the
  identical `fossroot install --machine` code path the CLI uses. The GUI
  itself never runs as root.
- **Remove from the machine-wide store** in the GUI (previously per-user only).
- **Windows arm64** and **Linux aarch64** release builds (exe; AppImage, deb,
  rpm).
- `fossroot status --json` now includes a `platform` object describing the
  trust-store layout (`has_user_store`, store names, elevation hint).
- Linux backend runtime-verified in CI: every push installs the live DISA
  bundle into a root-owned Ubuntu trust store, checks coverage, and removes it.
- Black-box CLI tests (`--version`, `--help`, completions, man pages,
  fail-closed on bad input) on all three CI platforms.
- Footer in the GUI showing OS, privilege level, and version.

### Changed
- The GUI adapts to the platform's trust-store model: Windows and macOS show
  a per-user card and a machine-wide card with native names (Login keychain /
  System keychain); Linux, which has a single system-wide store, shows one.
- `fossroot install` / `remove` on Linux always target the system store
  (`--machine` is implied), and status output no longer prints two identical
  "user" and "machine" lines there.
- Elevation errors now name the actual store and the platform's way to
  elevate (`sudo` / Administrator shell) instead of Windows-specific wording.
- macOS: `install --machine` from a non-root shell fails fast with a clear
  message instead of a Security.framework error mid-way.

### Removed
- The `fossroot-agent` native-messaging host, the `fossroot-pdf` CAC PDF
  signing crate, and the CAC Reset browser extension. They were exploratory
  and outside the trust-store-manager scope; Fossroot is one binary again.

## [0.2.0] — 2026-08-02
- macOS: fixed trust-store enumeration and removal (first real-hardware
  validation, thanks @8tp).
- Linux packaging: AppImage, deb, rpm built in CI and attached to releases;
  AUR, Nix, Snap, Flatpak, and Gentoo definitions.
- App identity: icon set, window/exe icons, shell completions, man pages.

## [0.1.0] — 2026-07-23
- Initial release: verified DoD/ECA/JITC/WCF bundle fetch, diff, install,
  remove, export; Windows, macOS, and Linux trust-store backends; egui GUI
  and CLI in one binary.

[0.3.0]: https://github.com/danielneustadter/fossroot/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/danielneustadter/fossroot/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/danielneustadter/fossroot/releases/tag/v0.1.0
