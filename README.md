# Fossroot

[![CI](https://github.com/danielneustadter/fossroot/actions/workflows/ci.yml/badge.svg)](https://github.com/danielneustadter/fossroot/actions/workflows/ci.yml)
[![Release](https://github.com/danielneustadter/fossroot/actions/workflows/release.yml/badge.svg)](https://github.com/danielneustadter/fossroot/actions/workflows/release.yml)

**Open-source, single-binary manager for Department of Defense (DoD) PKI CA
certificate trust stores.** A modern, cross-platform, auditable replacement
for DISA's InstallRoot utility.

![Fossroot GUI](docs/screenshot-main.png)

> **Unofficial community tool.** Fossroot is not affiliated with, endorsed by,
> or supported by the U.S. Department of Defense (DoD), DISA, or any
> government agency. "InstallRoot" is DISA's product; Fossroot is an
> independent open-source reimplementation of the same end-user need.

## What it does

Using DoD websites (OWA, myPay, MilConnect, and so on) from a personal
computer requires the DoD PKI root and intermediate CA certificates in your
computer's trust store. DISA's InstallRoot tool does this, but it is
Windows-only, closed source, and frozen at v5.6 (2024). Fossroot runs on
**Windows, macOS, and Linux**, handles the DoD, ECA, JITC, and WCF bundle
groups, and:

- **Fetches the latest official bundle** live from DISA's distribution point
  (`dl.dod.cyber.mil`). Fossroot never installs certificates of its own.
- **Checks everything before touching your computer**: DISA's signed checksum
  file, the checksum of the bundle, and that every certificate chains (with
  real RSA/ECDSA signature checks) to a root CA whose fingerprint is
  **pinned in the source code** for that bundle group. Any failure and
  nothing is installed.
- **Shows you exactly what will change** before any change: what is
  installed, what is missing, what is expired, and which outdated DoD CAs
  could be removed.
- **Installs without admin** by default on Windows and macOS (your own user
  trust store), or machine-wide with the normal administrator prompt.
- **Removes cleanly.** `remove` takes out every certificate in the current
  DISA bundle, whoever installed it (Fossroot, InstallRoot, or your IT
  department), and touches nothing outside the bundle. Fossroot itself leaves
  no other trace on your system.

## Which bundle do I need?

| Bundle | Who needs it |
|---|---|
| **DoD** (default) | Almost everyone: CAC login, OWA, myPay, MilConnect, and other DoD sites. |
| **ECA** | Only if you deal with people or companies holding External Certification Authority (ECA) certificates, for example some defense contractors. |
| **JITC** | Test only. These are interoperability **test** CAs; do not install on an everyday computer. |
| **WCF** | Only if you are behind a DoD web proxy that inspects TLS traffic. It lets that proxy see your encrypted traffic, so do not install it otherwise. |

If you are not sure, you need **DoD** only. Fossroot shows a warning before
installing JITC or WCF.

## Install

Every download is a single self-contained program: no installer, no service,
no telemetry, no config files. Delete it and it is gone.

| Platform | Get it |
|---|---|
| **Windows** (x86_64, arm64) | Two files on [Releases](https://github.com/danielneustadter/fossroot/releases): `fossroot-<version>-windows-<arch>.exe` (double-click for the app) and `fossroot-cli-<version>-windows-<arch>.exe` (for terminals and scripts). See [Windows first launch](#windows-first-launch). |
| **macOS** (Apple Silicon + Intel) | `Fossroot-<version>-macos-universal.dmg` from [Releases](https://github.com/danielneustadter/fossroot/releases), drag to Applications. See [macOS first launch](#macos-first-launch). |
| **Linux, any distro** (x86_64, aarch64) | `Fossroot-<version>-<arch>.AppImage` from Releases, `chmod +x`, run |
| Debian / Ubuntu (amd64, arm64) | `sudo apt install ./fossroot_<version>-1_<arch>.deb` |
| Fedora / RHEL (x86_64, aarch64) | `sudo dnf install ./fossroot-<version>-1.<arch>.rpm` |
| Arch | `fossroot-git` PKGBUILD in [`packaging/aur/`](packaging/aur/) (`makepkg -si`) |
| Nix | `nix run github:danielneustadter/fossroot` |
| From source (any) | `cargo build --release` with Rust 1.89 or newer |

Check downloads against the `.sha256` / `SHA256SUMS.*` files attached to each
release. Details per format: [docs/packaging.md](docs/packaging.md).

### Windows first launch

1. **SmartScreen.** The exe is not yet code-signed, so Windows may say
   "Windows protected your PC". Click **More info**, then **Run anyway**.
   This happens once per download.
2. **One security prompt per new root CA.** When you install for your own
   user account (the default, no admin needed), Windows asks you to confirm
   each new root certificate ("You are about to install a certificate from a
   certification authority..."). Click **Yes** for each one. The DoD bundle
   has four roots, so expect up to four prompts.
3. **Local Machine** (all users on the computer) needs administrator rights:
   in the app, click **Relaunch as admin** and accept the UAC prompt. From a
   terminal, use an Administrator shell with `fossroot-cli.exe install --machine`.

Use `fossroot-cli-<version>-windows-<arch>.exe` (rename it to
`fossroot-cli.exe` if you like) for anything typed in `cmd` or PowerShell.
The app exe `fossroot.exe` is a windowed program, so the shell does not wait
for it and cannot see its exit code; it will not ask questions in a terminal.

### macOS first launch

The macOS build is signed but **not yet notarized** with Apple, so macOS
blocks it the first time.

- **macOS 15 (Sequoia) and later:** open `Fossroot.app` once (it is blocked),
  then go to **System Settings > Privacy & Security**, scroll down, and click
  **Open Anyway** next to the Fossroot message. Confirm with your password.
  Control-click > Open no longer works for this on macOS 15.
- **macOS 14 and earlier:** Control-click `Fossroot.app` > **Open** > **Open**,
  once.
- Or, from a terminal: `xattr -dr com.apple.quarantine /Applications/Fossroot.app`

When installing into your login keychain, macOS asks for your login password
once for each new root CA (to change its trust settings). This is expected.

The binary inside the bundle is also the CLI:
`/Applications/Fossroot.app/Contents/MacOS/fossroot status`.

## Usage

```text
fossroot                            # the app (GUI)
fossroot status                     # read-only: verification + coverage report
fossroot status --check             # for scripts: exit 1 if missing, 2 if only stale
fossroot status --json              # machine-readable (schema_version 2)
fossroot install                    # install missing CAs (per-user on Windows/macOS: no admin)
fossroot install --machine          # machine-wide (admin/sudo)
fossroot install --prune            # also remove outdated DoD CAs (DoD group only)
fossroot remove                     # remove every CA in the current bundle
fossroot export --out DIR           # .cer files + <group>_ca_chain.pem (Firefox, Java, WSL)
fossroot verify FILE.zip            # check a bundle file, change nothing
fossroot install --offline FILE.zip # use a hand-carried bundle (no download)
fossroot --group eca status         # ECA / JITC / WCF bundle groups
fossroot --proxy http://proxy:8080 status   # download through a proxy
fossroot completions zsh            # shell completions (bash, zsh, fish, powershell, elvish)
```

On **Windows**, type `fossroot-cli.exe` instead of `fossroot` in a terminal.

- `install` and `remove` ask before changing anything. Add `--yes` to skip
  the question in scripts; without a terminal to ask, `--yes` is required.
- `--offline FILE` works with `status`, `install`, `remove`, and `export`.
  The file decides the group; if you also pass `--group` and it does not
  match, Fossroot stops with an error.
- `--proxy URL` applies to every command. Without it, the `HTTPS_PROXY` and
  `ALL_PROXY` environment variables are used.

**Exit codes:** `0` success; `1` error, declined prompt, or any certificate
that failed to install/remove; `status --check`: `1` if any bundle CA is
missing, `2` if only outdated DoD CAs remain.

![Fossroot CLI status](docs/screenshot-cli.png)

The same verification runs whether you use the app or the CLI. What you see
is exactly what will change, and nothing is written until you confirm.

### Machine-wide installs

| Platform | Per-user store | Machine-wide store |
|---|---|---|
| Windows | `Current User`, no admin; Windows confirms each new root | `Local Machine`: app: **Relaunch as admin** (UAC); CLI: Administrator shell |
| macOS | Login keychain, no admin | System keychain: app: native password prompt; CLI: `sudo fossroot install --machine` |
| Linux | *none*: Linux has one system-wide store | app: polkit password prompt; CLI: `sudo fossroot install` (`--machine` implied) |

On macOS and Linux the app never runs as root: it runs the exact
`fossroot install --machine` command through the OS's own authorization
dialog (`osascript` / `pkexec`) and refreshes when it finishes. On macOS,
`sudo fossroot install` without `--machine` is refused, because it would
target root's keychain instead of yours.

On Windows, Local Machine status also counts certificates deployed by Group
Policy, so CAs your IT department pushed show as installed.

### Browsers and other trust stores

- **Chrome, Edge, Safari, and everything that uses the OS store** pick up
  Fossroot's changes, usually after a browser restart.
- **Firefox** has its own store. On Windows and macOS, make sure
  `security.enterprise_roots.enabled` is `true` in `about:config` so it reads
  the OS store. On Linux, run `fossroot export` and import
  `dod_ca_chain.pem` under *Settings > Privacy & Security > Certificates >
  View Certificates > Authorities*.
- **Chrome/Chromium on Linux** uses the NSS database in `~/.pki/nssdb`, not
  the system store. Run `fossroot export` and import with `certutil`, for
  example:
  `certutil -d sql:$HOME/.pki/nssdb -A -t "CT,C,C" -n "DoD Root CA 3" -i fossroot-export/<file>.cer`
- **Java** and other private keystores: `fossroot export` writes one `.cer`
  per CA plus a PEM chain for `keytool -importcert`.

## Troubleshooting

**The download fails.**
- On a work, base, or hotel network you may be behind a proxy. Use
  `--proxy http://host:port`, or set `HTTPS_PROXY`.
- Or download `unclass-certificates_pkcs7_DoD.zip` from DISA on another
  computer, copy it over, and run `fossroot install --offline <file>.zip`.
  In the app, drag and drop the zip onto the window, or paste its path.
- `fossroot verify <file>.zip` checks a copied bundle without changing
  anything.

**Fossroot says everything is installed, but sites still fail.**
- Close and reopen the browser completely (all windows).
- Firefox and Chrome on Linux use their own stores; see
  [Browsers and other trust stores](#browsers-and-other-trust-stores).
- Check you picked the right bundle ([Which bundle do I need?](#which-bundle-do-i-need)).
  CAC readers and middleware are a separate issue that Fossroot does not handle.

**Windows: nothing happens / no output in the terminal.** Use
`fossroot-cli.exe`, not `fossroot.exe`, in `cmd` or PowerShell.

**`status --check` returns 2.** Only outdated DoD CAs remain. They are
harmless; remove them with `fossroot install --prune` if you like.

## Why trust it?

You should not trust *any* third-party root-CA installer blindly, including
this one. Fossroot's answer:

1. **100% open source.** Every line that touches your trust store is in this
   repo, in memory-safe Rust.
2. **Root CAs are pinned per group.** Every root CA Fossroot will accept is
   pinned by SHA-256 fingerprint in
   [`verify.rs`](crates/fossroot-core/src/verify.rs): DoD (4 roots), ECA (2),
   JITC (10), and WCF (1). A bundle whose certificates do not chain to its own
   group's pinned roots is rejected. This matters because DISA signs each
   bundle's checksum manifest with an individual's DoD CAC email-signing
   certificate, so a valid signature only proves "signed by some DoD
   certificate holder". Fossroot treats that signature as a checksum layer;
   the pins are the real anchor, so a forged manifest cannot add a root.
3. **Never bundles the certificates it installs.** Those always come live from
   DISA (or from a file you choose with `--offline`). The only certificate
   material in the binary is the four public DoD root CAs, embedded as
   verification anchors and checked against their pins at load. The real DISA
   bundles under `crates/fossroot-core/tests/fixtures/` are test data for CI
   and are not in the binary.
4. **Fail-closed verification.** If the manifest signature, a checksum, a CA
   constraint, a size limit, or a single chain fails, nothing is installed.
5. **Careful removal.** `--prune` only ever considers DoD CAs in the DoD
   group; it never touches JITC, WCF, ECA, NSS, or end-entity certificates.
6. **Single portable binary.** No installer, no services, no telemetry, no
   update check, no config files. Delete it and it is gone.
7. **Every release is built in public CI** from a tagged commit, on GitHub's
   own runners, with checksums and signed build-provenance attestations
   attached (check one with `gh attestation verify <file> --repo
   danielneustadter/fossroot`). Or build it yourself with
   `cargo build --release`.

Details: [docs/threat-model.md](docs/threat-model.md). To report a security
issue, see [SECURITY.md](SECURITY.md).

## Platforms

| Platform | Trust store | Verified |
|---|---|---|
| Windows 10/11 (x86_64, arm64) | CryptoAPI `ROOT`/`CA`, Current User & Local Machine (+ Group Policy, Enterprise for status) | Real hardware; Local Machine install/remove and Current User roundtrip in CI |
| macOS 11+ (Apple Silicon, Intel) | Security.framework login & System keychains + trust settings | Real hardware (macOS 26, Apple Silicon); login-keychain roundtrip in CI |
| Linux (x86_64, aarch64) | `update-ca-certificates` (Debian/Ubuntu), `update-ca-trust` (RHEL/Fedora, Arch), `/etc/pki/trust/anchors` (openSUSE) | Full root install/remove of the vendored DISA DoD bundle in CI (Ubuntu) |

All three build, test, clippy, and fmt on every push; the
[Package](.github/workflows/package.yml) workflow builds every artifact and
exercises the trust stores on every push too.

## Building

```bash
cargo build --release                               # target/release/fossroot
cargo build --release --features fossroot/cli-bin  # also fossroot-cli (Windows console exe)
cargo test --workspace                              # unit, CLI, and real-bundle tests, no network
```

The real-bundle verification and tamper-rejection tests use the DISA bundles
vendored in [`crates/fossroot-core/tests/fixtures/`](crates/fossroot-core/tests/fixtures/)
and run everywhere with no setup. Packaging scripts for each platform live
under [`packaging/`](packaging/).

## Roadmap

- Code signing: Windows Authenticode and macOS notarization (removes the
  first-launch prompts), then winget and a Homebrew cask
- Firefox/Thunderbird NSS profile support on Linux
- Publish the scaffolded packages: AUR, nixpkgs, Snap (classic review), Gentoo GURU

See [CHANGELOG.md](CHANGELOG.md) for what shipped in each release.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
