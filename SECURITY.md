# Security policy

Fossroot writes root CA certificates into operating-system trust stores, so a
bug in it can matter more than a bug in most tools. Reports are welcome.

## Supported versions

| Version | Supported |
|---|---|
| 0.4.x | Yes |
| < 0.4 | No. Upgrade: 0.3.0 and earlier have a `--prune` bug that can delete installed DoD CAs, and pin only the DoD roots. |

Fixes are released as a new patch version; there are no backports to older
minor versions.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:

1. Go to <https://github.com/danielneustadter/fossroot/security>.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version and platform, and how to
   reproduce it. A bundle file or command line that triggers it is ideal.

Do not open a public issue or pull request for a suspected vulnerability.

**What to expect:** this is a volunteer project, so response is best effort.
You should get an acknowledgement within 7 days. Once a fix is ready it is
released and a GitHub Security Advisory is published, crediting you unless
you ask otherwise.

## Scope

In scope:

- **Verification bypass:** any way to make Fossroot accept a bundle, manifest,
  or certificate chain it should reject, including a root CA that is not in
  the pin table for its group, a forged or altered manifest, checksum
  mismatches, CA-constraint or signature-algorithm checks, and zip/size-limit
  handling (including crashes or excessive memory use on crafted input).
- **Trust-store writes outside the bundle:** installing, removing, or pruning
  any certificate that is not part of the verified bundle (or, for `--prune`,
  not an outdated DoD CA in the DoD group), or writing to a store or path the
  user did not choose.
- **Elevation issues:** anything that lets another program or user abuse
  Fossroot's administrator path (UAC relaunch on Windows, `osascript` on
  macOS, `pkexec` / AppImage relaunch on Linux) to run code or write as
  admin/root.
- **Supply chain:** problems in release artifacts, the build and release
  workflows, packaging definitions, or dependencies that would let someone
  ship altered Fossroot binaries.

Out of scope:

- **DISA's own PKI:** the contents of DISA's bundles, the security of DoD CA
  keys, or how DISA signs manifests. Report those to DISA.
- **A compromised operating system or administrator account:** an attacker
  who already controls the OS or has admin/root can change the trust store
  directly, without Fossroot.
- A user deliberately installing the JITC (test) or WCF (TLS inspection)
  bundles after the warning Fossroot shows.
- Missing hardening with no demonstrated impact (for example, the lack of
  Authenticode signing, which is already on the roadmap).

See [docs/threat-model.md](docs/threat-model.md) for what Fossroot defends
against and how.
