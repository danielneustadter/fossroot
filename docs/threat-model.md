# Threat model

Scope: Fossroot 0.4.x. This page describes what Fossroot protects, who it
protects against, how, and where its protection ends. Report gaps through
[SECURITY.md](../SECURITY.md).

## Assets

- **The user's trust stores**: the Windows `ROOT`/`CA` stores (Current User,
  Local Machine), the macOS login and System keychains with their trust
  settings, and the Linux system anchor directory. Anything added to a root
  store can vouch for any website, code signature, or email.
- **The integrity of the Fossroot binary** the user runs, and the privileges
  it is granted (administrator/root for machine-wide installs).
- **Existing trust** the user already relies on: certificates installed by
  InstallRoot, Group Policy, or IT must not be removed by mistake.

## Attackers

1. **Network attacker (MITM)** between the user and `dl.dod.cyber.mil`,
   including a hostile proxy or Wi-Fi network.
2. **Malicious hand-carried bundle**: a zip or `.p7b` passed with `--offline`
   or dropped onto the GUI, crafted by anyone.
3. **Any DoD certificate holder forging a manifest.** DISA signs bundle
   manifests with an individual's DoD CAC email-signing certificate (EKU
   emailProtection, issued by a DOD EMAIL CA). A manifest signature that
   chains to a DoD root therefore only proves "signed by some DoD
   certificate holder", which is millions of people.
4. **Compromised dependency** published to crates.io.
5. **Compromised CI**: the GitHub Actions workflows or a third-party action
   used to build releases.
6. **Local unprivileged program** trying to hijack Fossroot's elevation path.

## Defences

| Layer | What it does | Stops |
|---|---|---|
| **TLS** | Download only over HTTPS (rustls) from DISA's fixed URL; no other network destination exists in the binary. | 1 (opportunistic tampering) |
| **CMS manifest** | The bundle's `.sha256` manifest must be a valid CMS SignedData: content type, eContentType, and single-valued signed attributes checked; the signer must chain to a pinned DoD root. SHA-1 is accepted here only, because DISA uses it. | 1, casual tampering of 2 |
| **Checksum** | The `.p7b` must match the digest in the signed manifest. Exactly one main `.p7b` and one `.sha256`; the `.p7b` name must match the group. | 1, 2 |
| **Per-group root pins** | Every certificate must chain to a root whose SHA-256 fingerprint is pinned for that group: DoD 4, ECA 2, JITC 10, WCF 1 (`verify.rs`, `pinned_roots`). This is the real trust anchor; the manifest is a checksum layer. | **3**, and 1/2 even with a valid manifest |
| **CA constraints** | Every issuer in a chain must have basicConstraints `cA=TRUE` and `keyCertSign`; real RSA/ECDSA signature checks; SHA-1 certificate signatures rejected outside the JITC test bundle. | 2, 3 (leaf posing as CA, weak signatures) |
| **Size limits** | 64 MiB archive, 16 MiB per entry, 256 entries, 2000 certificates; empty or roots-only bundles rejected. | 2 (resource exhaustion, degenerate bundles) |
| **Scoped prune** | `--prune` only runs for the DoD group with a signed zip, and only considers DoD CAs (CN "DoD ... CA"); never JITC, WCF, ECA, NSS, or end-entity certificates. `remove` only touches certificates in the verified bundle. | Accidental loss of existing trust |
| **Elevation hygiene** | The GUI never runs as root on macOS/Linux; it runs `fossroot install --machine` via `osascript`/`pkexec`. On Linux, `$APPIMAGE` is trusted only when running inside `$APPDIR` and the file is owned by the user or root. | 6 |
| **No telemetry** | No update check, no analytics, no config or persistence. | Data leakage; reduces attack surface |
| **Public builds** | Releases built from tags on GitHub-hosted runners with no build cache, `--locked`, and third-party actions pinned to commit SHAs; only the final publish job can write to the repository. Checksums plus signed build-provenance attestations for every file. `Cargo.lock` committed; `cargo-deny` checks advisories, licenses, and sources (crates.io only) on every push and weekly. | Partially 4 and 5 (see below) |

Everything is fail-closed: any failed check means nothing is written.

## Not defended

- **Compromised DISA CA keys.** If a pinned root's private key, or an
  intermediate under it, is compromised, the attacker's certificates verify.
  Fossroot trusts exactly what DISA's PKI trusts.
- **A compromised OS or administrator account.** Such an attacker can edit
  the trust store directly or replace Fossroot.
- **A user choosing to install WCF or JITC.** WCF is a TLS inspection PKI
  that lets a DoD proxy read encrypted traffic; JITC is a test PKI. Fossroot
  warns, but installs them if the user insists.
- **Compromised dependencies or CI, fully.** Reviews, the lockfile, and public
  builds raise the bar but do not prove a release is clean. Releases are not
  yet Authenticode-signed or notarized, and builds are not yet bit-for-bit
  reproducible.
- **Distribution after download**: a tampered copy of the Fossroot binary
  itself. Check the published SHA-256 sums.

## Pin update procedure

DISA occasionally adds a root CA. Fossroot will then reject the new bundle by
design. The procedure:

1. A new DISA root appears in a bundle. Verification fails for users with a
   "terminates at unpinned root" error, and the real-bundle tests fail once the vendored
   fixture in `crates/fossroot-core/tests/fixtures/` is updated.
2. The maintainer obtains the new root's SHA-256 fingerprint **out of band**,
   from DISA's published sources on `cyber.mil` (PKI/PKE documents, STIGs),
   and confirms it matches the certificate in the bundle. A bundle never
   vouches for its own new root.
3. The maintainer adds the fingerprint to the group's table in
   `crates/fossroot-core/src/verify.rs` in a dedicated, reviewed commit whose
   message records the provenance, updates the fixture table, and ships a
   release noting the new root in the CHANGELOG.

Pins are never added automatically, and the pin table is never widened to
make a failing bundle pass without step 2.
