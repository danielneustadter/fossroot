# Changelog

All notable changes to Fossroot. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [Unreleased]

### Fixed
- **macOS: `sudo fossroot remove --machine` no longer hangs without a
  display.** macOS requires a person at the screen to approve removing the
  *last* admin trust setting, and the Security API asks for approval to
  remove any admin trust setting, so over ssh, MDM, or CI removal waited
  forever (also `install --prune`). The System keychain is now managed
  through Apple's `/usr/bin/security` tool, which needs no approval when run
  as root. The last remaining admin trust setting is overwritten with the
  neutral "unspecified" result (it grants nothing) instead of being deleted.
  A root now counts as installed only if its trust settings actually grant
  trust. Each `security` call has a 2-minute deadline: if macOS still asks
  for approval, Fossroot stops with an explanation instead of hanging. The
  login keychain still uses the Security API.

## [0.4.1] - 2026-12-12

A bug-fix release for macOS and Linux trust stores. Windows behaviour is
unchanged.

### Fixed
- **macOS: a root whose trust step failed is now repaired.** A root CA that
  made it into the keychain but whose "always trust" settings could not be
  applied used to show as installed forever, so `install` never retried it.
  A root now counts as installed only when it also has trust settings in the
  matching domain (user for the login keychain, admin for the System
  keychain); otherwise it shows as missing and the next `install` re-applies
  the settings.
- **macOS: "already in the keychain" is detected by error code**
  (`errSecDuplicateItem`) instead of by matching English error text, which
  could fail on other system languages.
- **Linux: a failed `update-ca-certificates` / `update-ca-trust` is retried.**
  If the rebuild of the system trust bundle failed (or was interrupted),
  every later run saw the certificate files in place, reported them
  installed, and never rebuilt. Fossroot now records a pending rebuild in
  `/var/lib/fossroot/rebuild-pending` until one succeeds, and also notices
  anchors newer than the consolidated bundle (from earlier versions).
  `install` and `remove` finish the rebuild even when there is nothing to add
  or remove.

### Security
- Upgraded `rsa` to 0.10 (with `sha1`/`sha2` 0.11), which fixes
  RUSTSEC-2023-0071 (Marvin timing attack). Fossroot only verifies RSA
  signatures with public keys, so it was never exposed, but the advisory
  exception in `deny.toml` is gone.

## [0.4.0] - 2026-12-11

A security and reliability release. Everyone should upgrade. If you used
`--prune` with a non-DoD group on 0.3.0 or earlier, run `fossroot status`
and reinstall the DoD bundle if anything shows as missing.

### Security
- **`--prune` could delete the wrong certificates.** On 0.3.0,
  `fossroot --group eca install --prune` (or JITC/WCF) treated every installed
  DoD CA as "stale" and removed them all, breaking access to DoD sites
  (reproduced on Windows). Stale detection now runs only for the DoD group,
  only considers DoD CAs (common name "DoD ... CA"), never touches JITC, WCF,
  ECA, NSS, or end-entity certificates, and lists each certificate once.
  `--prune` is refused unless the group is DoD and the bundle is a signed zip.
- **Every bundle group's root CAs are now pinned**, not just DoD's: DoD (4
  roots), ECA (2), JITC (10), and WCF (1). DISA signs bundle manifests with an
  individual's DoD CAC email-signing certificate, so a valid manifest signature
  only proves "signed by some DoD certificate holder". Before this release, a
  manifest forged by any DoD cert holder could have introduced a new root CA
  into a non-DoD bundle. Now a bundle can only contain roots whose SHA-256
  fingerprints are in the source code.
- **Stricter certificate chain building.** Every issuer must have
  basicConstraints `cA=TRUE` and the `keyCertSign` key usage, so an ordinary
  certificate can no longer act as a CA. SHA-1 certificate signatures are
  rejected, except inside the JITC test bundle (which still contains a live
  SHA-1 NSS intermediate). SHA-1 remains accepted for the CMS manifest
  signature only, because that is what DISA uses today.
- **Stricter manifest (CMS) checks.** The content type, the eContentType, and
  single-valued signed attributes are validated. A manifest with several
  SignerInfos verifies if any one of them verifies.
- **Limits on bundle files.** Zip archives are capped at 64 MiB, 16 MiB per
  entry, 256 entries, and 2000 certificates. A bundle must contain exactly one
  main `.p7b` and one `.sha256`, the `.p7b` filename must name the group, and
  empty or roots-only bundles are rejected.
- **Linux AppImage elevation hardened.** When relaunching under `pkexec`,
  `$APPIMAGE` is only trusted if Fossroot is running from inside `$APPDIR` and
  the file is owned by the current user or root, so another program cannot
  redirect the admin prompt to a different executable.
- **WCF now carries a warning**, like JITC: the WCF bundle is the DoD TLS
  inspection PKI and is only needed behind a DoD web proxy.

### Fixed
- **Windows: exit codes and prompts in terminals.** The release `fossroot.exe`
  is a GUI program, so `cmd` and PowerShell do not wait for it: exit codes
  were lost and the confirmation prompt raced the shell prompt. Releases now
  also ship a console program, `fossroot-cli.exe`, for terminals and scripts
  (see Added). Run from an interactive shell, `fossroot.exe` no longer prompts;
  it tells you to use `--yes` or `fossroot-cli.exe`.
- **Windows: Group Policy roots.** Local Machine status now also counts the
  Group Policy and Enterprise stores, so roots deployed by your IT department
  no longer show as missing.
- **Windows:** `--machine` without administrator rights is explained up front
  instead of failing part way; a token handle leak was fixed.
- **macOS:** `sudo fossroot install` without `--machine` is refused. It would
  have written to root's own login keychain, not yours.
- **`--offline` now honours `--group`.** If they disagree, Fossroot stops with
  an error; without `--group`, the file decides the group.
- **install / remove keep going past a single failed certificate**, print a
  summary, and exit nonzero. Declining the prompt exits 1. With no interactive
  terminal and no `--yes`, Fossroot reports an error instead of silently doing
  nothing.
- **GUI:** Install and Remove act on the bundle that was already verified (no
  second download); a race while loading was fixed; per-certificate failures
  are reported.

### Added
- **`fossroot-cli.exe` on Windows**: the same program built as a console app
  (`cargo build --release --features fossroot/cli-bin`). Use it in terminals,
  scripts, Intune, and scheduled tasks.
- **`fossroot verify <file>`** checks a bundle zip or `.p7b` and prints the
  report without touching any trust store. Useful before carrying a bundle
  to an air-gapped machine.
- **`fossroot status --check`** for compliance scripts: exit 1 if any bundle CA
  is missing, 2 if only stale DoD CAs remain, 0 if all set.
- **Proxy support.** `--proxy URL` on every command; the `HTTPS_PROXY` and
  `ALL_PROXY` environment variables are honoured by default. Downloads are
  retried 3 times and failures explain what to try next.
- **Linux:** openSUSE (`/etc/pki/trust/anchors`) and Arch
  (`/etc/ca-certificates/trust-source/anchors` + `update-ca-trust`) layouts.
- **GUI:** drag and drop a bundle zip, or paste its path, to work offline; the
  failure screen explains the offline option; outdated DoD CAs are listed with
  a prune hint.
- **Real DISA bundles for all four groups are vendored as test fixtures**
  (`crates/fossroot-core/tests/fixtures/`), so real verification and tamper
  tests run on every CI platform without network access or environment
  variables. They are test data only and are not in the binary.
- **Release provenance.** Every release file gets a signed build-provenance
  attestation (`gh attestation verify <file> --repo danielneustadter/fossroot`),
  and the Windows exes are listed in a new `SHA256SUMS.windows`.

### Changed
- **`status` headline:** `Effective trust: N/M ... (OK, all set | INCOMPLETE)`.
  `status --json` gains `schema_version` (2), `fossroot_version`,
  `effective {installed, total}`, and `bundle.verify.roots_pinned`.
- **GUI wording:** a plain headline ("This computer trusts all N ... CAs" or
  "N of M missing, click Install"). The remove confirmation names the group and
  certificate count, Esc cancels it, and other actions are blocked while it is
  open. Windows **Relaunch as admin** keeps the selected group, closes the old
  window, and tells you if UAC was declined. The GUI scales with zoom instead
  of a fixed pixel size.
- **`export`:** the chain file is named `<group>_ca_chain.pem`
  (`dod_ca_chain.pem` for DoD), and certificates with the same common name get
  a thumbprint suffix instead of overwriting each other.
- All CLI output is plain ASCII.
- **Minimum supported Rust version is now 1.89** (declared as
  `rust-version` and checked in CI).

## [0.3.0] - 2026-09-09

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

## [0.2.0] - 2026-08-02
- macOS: fixed trust-store enumeration and removal (first real-hardware
  validation, thanks @8tp).
- Linux packaging: AppImage, deb, rpm built in CI and attached to releases;
  AUR, Nix, Snap, Flatpak, and Gentoo definitions.
- App identity: icon set, window/exe icons, shell completions, man pages.

## [0.1.0] - 2026-07-23
- Initial release: verified DoD/ECA/JITC/WCF bundle fetch, diff, install,
  remove, export; Windows, macOS, and Linux trust-store backends; egui GUI
  and CLI in one binary.

[Unreleased]: https://github.com/danielneustadter/fossroot/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/danielneustadter/fossroot/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/danielneustadter/fossroot/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/danielneustadter/fossroot/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/danielneustadter/fossroot/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/danielneustadter/fossroot/releases/tag/v0.1.0
