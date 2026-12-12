# DISA bundle fixtures

Official, unmodified DISA certificate bundles, used by `tests/real_bundle.rs`
so the real verification path (CMS manifest, checksums, pinned-root chains)
and its negative tests run on every CI platform.

They are **test data only**. The Fossroot binary never embeds or installs
them: it always downloads the current bundle from DISA, or uses a file you
pass with `--offline`.

Downloaded 2026-12-11 from
`https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_<GROUP>.zip`.

| File | Bytes | SHA-256 |
|---|---|---|
| `unclass-certificates_pkcs7_DoD.zip` | 121215 | `32595adbe752df5823cedd2c6a4f206c07fcc3c1520fb831015204e9fbb75711` |
| `unclass-certificates_pkcs7_ECA.zip` | 24686 | `ca921cb2bbddcf4acae505280d6ab192f12573c30e2b9b4a066aceb0ef849d70` |
| `unclass-certificates_pkcs7_JITC.zip` | 214885 | `7898feb6a9acb88052b3bd8e55cbdada63ba9981281a144d294a52c9fe3f0c7f` |
| `unclass-certificates_pkcs7_WCF.zip` | 36871 | `f59f59653a5b4fccce5f9c588f5722bac1ec53e4b0be831abad01d45f11f2a9a` |

When DISA publishes a new version, replace a file with the new download and
update this table. If a new root CA appears, the tests will fail until its
fingerprint is pinned in `src/verify.rs` on purpose.