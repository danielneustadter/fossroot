//! Fetching and unpacking DISA certificate bundle zips.

use std::io::{Cursor, Read};

use sha2::{Digest, Sha256};

use crate::certs::{hex, parse_p7b, CertInfo};
use crate::verify::{self, Manifest, VerifyReport};
use crate::{Error, Result};

/// DISA's stable distribution URL for the DoD-only bundle. Retained as a public
/// constant for callers that want the default group; see [`Group`] for the rest.
pub const DOD_BUNDLE_URL: &str = Group::Dod.url_const();

/// A DISA certificate-bundle group. Each is published at its own stable URL on
/// dl.dod.cyber.mil and always serves the latest version of that group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// DoD PKI: the certificates home users need for CAC-enabled DoD sites.
    Dod,
    /// External Certification Authorities (DoD-approved commercial issuers).
    Eca,
    /// JITC test PKI — for interoperability testing, not production trust.
    Jitc,
    /// Web Content Filtering (WCF) break-and-inspect PKI.
    Wcf,
}

impl Group {
    pub const ALL: [Group; 4] = [Group::Dod, Group::Eca, Group::Jitc, Group::Wcf];

    /// The archive basename DISA uses for this group's stable download.
    pub const fn slug(self) -> &'static str {
        match self {
            Group::Dod => "DoD",
            Group::Eca => "ECA",
            Group::Jitc => "JITC",
            Group::Wcf => "WCF",
        }
    }

    /// Short human name.
    pub const fn name(self) -> &'static str {
        match self {
            Group::Dod => "DoD PKI",
            Group::Eca => "ECA PKI",
            Group::Jitc => "JITC (test) PKI",
            Group::Wcf => "WCF PKI",
        }
    }

    /// Lowercase token accepted on the command line.
    pub const fn token(self) -> &'static str {
        match self {
            Group::Dod => "dod",
            Group::Eca => "eca",
            Group::Jitc => "jitc",
            Group::Wcf => "wcf",
        }
    }

    pub fn from_token(s: &str) -> Option<Group> {
        Group::ALL
            .into_iter()
            .find(|g| g.token() == s.to_lowercase())
    }

    /// JITC is a *test* PKI — installing it into a production trust store is
    /// almost never what a home user wants, so it is called out explicitly.
    pub const fn is_test_pki(self) -> bool {
        matches!(self, Group::Jitc)
    }

    /// A caution to show before installing this group, if any.
    ///
    /// JITC is a test PKI. WCF roots exist so DoD network proxies can decrypt
    /// and inspect TLS: trusting them lets anything holding a WCF-issued
    /// certificate intercept HTTPS on this machine. Neither belongs on a
    /// personal computer.
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Group::Jitc => Some(
                "JITC is a TEST PKI for interoperability testing. Do not install it into a \
                 production trust store.",
            ),
            Group::Wcf => Some(
                "WCF is the DoD Web Content Filtering PKI used to decrypt and inspect HTTPS \
                 on DoD networks. Trusting it lets WCF-issued certificates intercept your TLS \
                 traffic. Install it only on a machine that sits behind a DoD inspection proxy.",
            ),
            Group::Dod | Group::Eca => None,
        }
    }

    const fn url_const(self) -> &'static str {
        match self {
            Group::Dod => "https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_DoD.zip",
            Group::Eca => "https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_ECA.zip",
            Group::Jitc => "https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_JITC.zip",
            Group::Wcf => "https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_WCF.zip",
        }
    }

    pub fn url(self) -> &'static str {
        self.url_const()
    }
}

/// A fetched-and-verified certificate bundle.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub group: Group,
    /// e.g. "5.14"
    pub version: String,
    /// SHA-256 of the zip archive as downloaded (hex). Empty for bare p7b input.
    pub zip_sha256: String,
    pub certs: Vec<CertInfo>,
    pub verify: VerifyReport,
    /// Where this bundle came from (URL or file path).
    pub source: String,
}

/// Network options for [`Bundle::fetch_group_with`].
#[derive(Debug, Clone, Default)]
pub struct FetchOptions {
    /// Explicit proxy URL (`http://host:port`). When `None`, the standard
    /// `HTTPS_PROXY` / `ALL_PROXY` environment variables are honored.
    pub proxy: Option<String>,
}

/// Largest download or bundle file accepted (DISA's largest is ~250 KB).
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest single zip entry, after decompression.
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Most entries an archive may hold (DISA's have about ten).
const MAX_ENTRIES: usize = 256;

impl Bundle {
    /// Download and verify the DoD bundle. Convenience wrapper over [`fetch_group`].
    pub fn fetch() -> Result<Bundle> {
        Self::fetch_group(Group::Dod)
    }

    /// Download the latest bundle for `group` from DISA and verify it. Fails
    /// closed on any verification error.
    pub fn fetch_group(group: Group) -> Result<Bundle> {
        Self::fetch_group_with(group, &FetchOptions::default())
    }

    /// [`fetch_group`] with explicit network options. Transient failures
    /// (DNS, connect, timeouts, 5xx) are retried, four attempts in all over
    /// about ten seconds: some resolvers intermittently fail the CDN name.
    pub fn fetch_group_with(group: Group, opts: &FetchOptions) -> Result<Bundle> {
        let url = group.url();
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(20))
            .timeout(std::time::Duration::from_secs(60))
            .user_agent(concat!("fossroot/", env!("CARGO_PKG_VERSION")));
        builder = match &opts.proxy {
            Some(p) => builder.proxy(
                ureq::Proxy::new(p)
                    .map_err(|e| Error::Network(format!("invalid proxy {p}: {e}")))?,
            ),
            None => builder.try_proxy_from_env(true),
        };
        let agent = builder.build();

        let mut last = String::new();
        const ATTEMPTS: u32 = 4;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                // 1.5 s, 3 s, 4.5 s
                std::thread::sleep(std::time::Duration::from_millis(1500 * u64::from(attempt)));
            }
            match agent.get(url).call() {
                Ok(resp) => {
                    let mut raw = Vec::new();
                    resp.into_reader()
                        .take(MAX_ARCHIVE_BYTES + 1)
                        .read_to_end(&mut raw)?;
                    if raw.len() as u64 > MAX_ARCHIVE_BYTES {
                        return Err(Error::Network("download exceeds 64 MiB; refusing".into()));
                    }
                    return Self::from_zip_bytes_group(&raw, url, group);
                }
                // A definitive HTTP answer other than 5xx will not change on retry.
                Err(ureq::Error::Status(code, _)) if code < 500 => {
                    return Err(Error::Network(format!("{url}: HTTP {code}")));
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(Error::Network(format!(
            "{last}\nCould not reach dl.dod.cyber.mil after {ATTEMPTS} attempts. Check your \
             internet connection and proxy settings."
        )))
    }

    /// Load a bundle from a local file: either the official zip or a bare .p7b.
    ///
    /// For a zip the group is read from the archive; if `expected` is given and
    /// differs, this fails rather than silently verifying the wrong group. A
    /// bare .p7b carries no group, so `expected` (default DoD) decides which
    /// pins its roots must match.
    pub fn from_file(path: &std::path::Path, expected: Option<Group>) -> Result<Bundle> {
        let len = std::fs::metadata(path)?.len();
        if len > MAX_ARCHIVE_BYTES {
            return Err(Error::Verify(format!(
                "{} is {len} bytes; a DISA bundle is well under 64 MiB",
                path.display()
            )));
        }
        let raw = std::fs::read(path)?;
        let source = path.display().to_string();
        if raw.starts_with(b"PK") {
            let inferred = infer_group(&raw).ok_or_else(|| {
                Error::Verify(format!(
                    "{source}: no DISA bundle .p7b found; expected an \
                     unclass-certificates_pkcs7_<GROUP>.zip from dl.dod.cyber.mil"
                ))
            })?;
            if let Some(want) = expected {
                if want != inferred {
                    return Err(Error::Verify(format!(
                        "{source} is a {} bundle, but --group {} was requested",
                        inferred.name(),
                        want.token()
                    )));
                }
            }
            Self::from_zip_bytes_group(&raw, &source, inferred)
        } else {
            Self::from_p7b_bytes_group(&raw, &source, expected.unwrap_or(Group::Dod))
        }
    }

    /// Parse + verify an official zip, inferring the group from its filenames.
    pub fn from_zip_bytes(raw: &[u8], source: &str) -> Result<Bundle> {
        let group = infer_group(raw)
            .ok_or_else(|| Error::Verify(format!("{source}: cannot tell which bundle group")))?;
        Self::from_zip_bytes_group(raw, source, group)
    }

    /// Parse + verify the official zip layout (main `.p7b` + CMS `.sha256`
    /// manifest) for a known `group`.
    ///
    /// Trust flow: the CMS manifest is verified to a pinned DoD root (DISA signs
    /// every group's manifest with a DoD PKI credential), the main certificate
    /// file's SHA-256 is checked against that signed manifest, the file name
    /// (covered by the manifest) must name `group`, and finally every
    /// certificate must chain to a root pinned for `group`.
    pub fn from_zip_bytes_group(raw: &[u8], source: &str, group: Group) -> Result<Bundle> {
        let zip_sha256 = hex(&Sha256::digest(raw));
        let mut zip =
            zip::ZipArchive::new(Cursor::new(raw)).map_err(|e| Error::Zip(e.to_string()))?;
        if zip.len() > MAX_ENTRIES {
            return Err(Error::Zip(format!("archive has {} entries", zip.len())));
        }

        let mut p7b_names = Vec::new();
        let mut manifest_names = Vec::new();
        for i in 0..zip.len() {
            let name = zip
                .by_index(i)
                .map_err(|e| Error::Zip(e.to_string()))?
                .name()
                .map_err(|e| Error::Zip(e.to_string()))?
                .to_string();
            let base = name.rsplit('/').next().unwrap_or(&name).to_string();
            if is_main_p7b(&base) {
                p7b_names.push(name.clone());
            }
            if base.to_lowercase().ends_with(".sha256") {
                manifest_names.push(name.clone());
            }
        }
        let p7b_name = exactly_one(p7b_names, "main bundle .p7b")?;
        let manifest_name = exactly_one(manifest_names, "*.sha256 manifest")?;

        let read_entry =
            |zip: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str| -> Result<Vec<u8>> {
                let mut buf = Vec::new();
                zip.by_name(name)
                    .map_err(|e| Error::Zip(e.to_string()))?
                    .take(MAX_ENTRY_BYTES + 1)
                    .read_to_end(&mut buf)?;
                if buf.len() as u64 > MAX_ENTRY_BYTES {
                    return Err(Error::Zip(format!("{name} decompresses past 16 MiB")));
                }
                Ok(buf)
            };
        let p7b_bytes = read_entry(&mut zip, &p7b_name)?;
        let manifest_bytes = read_entry(&mut zip, &manifest_name)?;

        let p7b_base = p7b_name.rsplit('/').next().unwrap_or(&p7b_name);
        if !p7b_base
            .to_lowercase()
            .contains(&format!("_{}", group.slug().to_lowercase()))
        {
            return Err(Error::Verify(format!(
                "{p7b_base} is not a {} bundle",
                group.name()
            )));
        }

        let certs = parse_p7b(&p7b_bytes)?;
        require_nonempty(&certs)?;

        // Verify the CMS-signed manifest (anchored to a pinned DoD root), then
        // the p7b's checksum against it.
        let manifest: Manifest = verify::verify_manifest(&manifest_bytes, &certs)?;
        let expected = manifest
            .checksums
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(p7b_base))
            .map(|(_, h)| h.clone())
            .ok_or_else(|| Error::Verify(format!("manifest has no checksum for {p7b_base}")))?;
        let actual = hex(&Sha256::digest(&p7b_bytes));
        if expected != actual {
            return Err(Error::Verify(format!(
                "checksum mismatch for {p7b_base}: manifest {expected}, actual {actual}"
            )));
        }

        let roots = verify::verify_chains_pinned(&certs, group)?;
        Ok(Bundle {
            group,
            version: parse_version(&p7b_name).unwrap_or_else(|| "unknown".into()),
            zip_sha256,
            verify: chained_report(&certs, roots, Some(manifest.signer)),
            certs,
            source: source.to_string(),
        })
    }

    /// Parse + verify a bare DoD `.p7b` (no signed manifest available): every
    /// chain must terminate at a pinned DoD root.
    pub fn from_p7b_bytes(raw: &[u8], source: &str) -> Result<Bundle> {
        Self::from_p7b_bytes_group(raw, source, Group::Dod)
    }

    /// Parse + verify a bare `.p7b` for `group`: every chain must terminate at
    /// a root pinned for that group.
    pub fn from_p7b_bytes_group(raw: &[u8], source: &str, group: Group) -> Result<Bundle> {
        let certs = parse_p7b(raw)?;
        require_nonempty(&certs)?;
        let roots = verify::verify_chains_pinned(&certs, group)?;
        Ok(Bundle {
            group,
            version: parse_version(source).unwrap_or_else(|| "unknown".into()),
            zip_sha256: String::new(),
            verify: chained_report(&certs, roots, None),
            certs,
            source: source.to_string(),
        })
    }
}

fn chained_report(certs: &[CertInfo], roots: Vec<String>, signer: Option<String>) -> VerifyReport {
    VerifyReport {
        anchored_roots: roots,
        chained_ok: certs.len(),
        manifest_signed: signer.is_some(),
        manifest_signer: signer,
        roots_pinned: true,
    }
}

/// A bundle must deliver at least one pinned root and one intermediate. An
/// empty or roots-only "bundle" would verify trivially and then make every
/// installed CA look stale.
fn require_nonempty(certs: &[CertInfo]) -> Result<()> {
    if !certs.iter().any(|c| c.is_self_issued) || !certs.iter().any(|c| !c.is_self_issued) {
        return Err(Error::Verify(format!(
            "bundle has {} certificates but needs at least one root and one intermediate CA",
            certs.len()
        )));
    }
    Ok(())
}

fn exactly_one(mut names: Vec<String>, what: &str) -> Result<String> {
    match names.len() {
        0 => Err(Error::MissingFile(what.into())),
        1 => Ok(names.remove(0)),
        n => Err(Error::Verify(format!(
            "archive has {n} candidates for the {what} ({}); refusing to guess",
            names.join(", ")
        ))),
    }
}

/// The main bundle file is the group's aggregate DER `.p7b` — not a per-root
/// file and not the PEM sibling. DISA names it either `..._DoD.der.p7b` (dot) or
/// `..._eca_der.p7b` (underscore); both contain "der". Requiring "der" (and
/// excluding "pem") is what makes selection deterministic when the archive ships
/// both a DER and a PEM copy — otherwise a tampered DER file could be silently
/// ignored in favour of the untouched PEM one.
fn is_main_p7b(base: &str) -> bool {
    let b = base.to_lowercase();
    b.ends_with("p7b")
        && b.contains("der")
        && !b.contains("pem")
        && !b.contains("root")
        && !b.contains("_ca_")
}

/// Infer the group from the archive's main p7b filename.
fn infer_group(raw: &[u8]) -> Option<Group> {
    let mut zip = zip::ZipArchive::new(Cursor::new(raw)).ok()?;
    for i in 0..zip.len() {
        let name = zip.by_index(i).ok()?.name().ok()?.to_lowercase();
        let base = name.rsplit('/').next().unwrap_or(&name);
        if is_main_p7b(base) {
            for g in Group::ALL {
                if base.contains(&format!("_{}", g.slug().to_lowercase())) {
                    return Some(g);
                }
            }
        }
    }
    None
}

/// "…PKCS7_v5_14_DoD…" or "…pkcs7_v5_12_eca…" → "5.14" / "5.12"
fn parse_version(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    let idx = lower.find("_v")?;
    let rest = &lower[idx + 2..];
    // Take the leading run of digits and underscores (the version), stopping at
    // the first non-version character (e.g. the group slug).
    let ver: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .collect();
    let ver = ver.trim_matches('_');
    if ver.is_empty() || !ver.chars().next()?.is_ascii_digit() {
        return None;
    }
    Some(ver.replace('_', "."))
}

#[cfg(test)]
mod tests {
    use super::{parse_version, Group};

    #[test]
    fn version_from_names() {
        assert_eq!(
            parse_version("Certificates_PKCS7_v5_14_DoD.der.p7b").as_deref(),
            Some("5.14")
        );
        assert_eq!(
            parse_version("dir/certificates_pkcs7_v5_12_eca_der.p7b").as_deref(),
            Some("5.12")
        );
        assert_eq!(
            parse_version("Certificates_PKCS7_v5_17_JITC.der.p7b").as_deref(),
            Some("5.17")
        );
        assert_eq!(parse_version("random.p7b"), None);
    }

    #[test]
    fn group_tokens_roundtrip() {
        for g in Group::ALL {
            assert_eq!(Group::from_token(g.token()), Some(g));
        }
        assert_eq!(Group::from_token("DOD"), Some(Group::Dod));
        assert_eq!(Group::from_token("nope"), None);
    }
}
