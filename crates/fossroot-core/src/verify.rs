//! Bundle verification: pinned DoD trust anchors, certificate chain validation
//! with signature verification, and CMS signed-manifest verification.

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::OctetString;
use der::{Decode, Encode};
use rsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;

use crate::bundle::Group;
use crate::certs::{hex, CertInfo};
use crate::{Error, Result};

/// SHA-256 fingerprints of the DoD root CAs Fossroot will accept as trust anchors.
///
/// Provenance (2026-07-23): extracted from DISA's Certificates_PKCS7_v5_14_DoD
/// bundle (dl.dod.cyber.mil) and independently cross-checked against the
/// LocalMachine\Root store of a machine provisioned by DISA InstallRoot 5.6.
/// These match the fingerprints DISA publishes on cyber.mil (PKI/PKE document
/// library). If DISA ever adds a root, it must be added here deliberately.
///
/// These also anchor the CMS manifest signer of *every* group: DISA signs all
/// four bundles' checksum manifests with a DoD PKI credential.
pub const PINNED_ROOTS: &[(&str, &str)] = &[
    (
        "DoD Root CA 3",
        "b107b33f453e5510f68e513110c6f6944bacc263df0137f821c1b3c2f8f863d2",
    ),
    (
        "DoD Root CA 4",
        "559a5189452b13f8233f0022363c06f26e3c517c1d4b77445035959df3244f74",
    ),
    (
        "DoD Root CA 5",
        "1f4ede9dc2a241f6521bf518424acd49ebe84420e69daf5bac57af1f8ee294a9",
    ),
    (
        "DoD Root CA 6",
        "2a5e41aca93df7cc496d2369b7a0a037045d502f1abaaf76975fc07c6660cf93",
    ),
];

/// Root CAs of the ECA (External Certification Authority) PKI.
///
/// Provenance (2026-12-11): the self-issued certificates in DISA's
/// Certificates_PKCS7_v5_12_ECA bundle, fetched from dl.dod.cyber.mil, whose
/// CMS manifest verified to a pinned DoD root.
pub const PINNED_ECA_ROOTS: &[(&str, &str)] = &[
    (
        "ECA Root CA 4",
        "343ff530f246b00c71616a5d42541d551114baf74b7f786c7b42527586c6b22a",
    ),
    (
        "ECA Root CA 5",
        "ddf1c18f91ee0bdb64846e2e6a4e9e42ebea47ff4b0d7f6a8e9f036119af945d",
    ),
];

/// Root CAs of the JITC interoperability *test* PKIs (DoD, NSS, and ECA test
/// hierarchies).
///
/// Provenance (2026-12-11): the self-issued certificates in DISA's
/// Certificates_PKCS7_v5_17_JITC bundle, manifest-verified as above.
pub const PINNED_JITC_ROOTS: &[(&str, &str)] = &[
    (
        "DoD JITC Root CA 3",
        "058e89a6f8db8ad2a79da75b63eea62deaa5666fb9cfbf6dd11e584f50ba9866",
    ),
    (
        "DoD JITC Root CA 4",
        "5507a9e0834748792f909060a1cf1713d4d89ea281f193303767730799ab2b72",
    ),
    (
        "DoD JITC Root CA 5",
        "57e62069dade85daae049d2593209c82c859cf530d8c88052e51f40d7ddbd368",
    ),
    (
        "DoD JITC Root CA 6",
        "cb97c7d04891f8aa2b052da5597340ed552b4c76dd02b278bef9fae05f7d2cee",
    ),
    (
        "NSS JITC Root CA 1",
        "8581c7259e4c293118c556ee1b44fa65fe59077c0ec240098ac250d8c71f3713",
    ),
    (
        "NSS JITC Root CA 2",
        "5958907728fc21817da55fbafb12c25e4f2283001770d0b93ab23457e0a9cb5c",
    ),
    (
        "NSS JITC Root CA 4",
        "34830dbf6794fc6967016570c21a95e1744042fb18c67c83e31ed21d5734c6ea",
    ),
    (
        "NSS JITC Root CA 5",
        "eff88aaad47530000872dd27b2f34c37969e627cb7eff7a3ce456e239d9bf48c",
    ),
    (
        "ECA JITC Root CA 4",
        "e600f8fe8a0439b017345f0f8a7f3cbb007bbcef271ea4981e7ca613584aa31e",
    ),
    (
        "ECA JITC Root CA 5",
        "edcea251e35d2a91073495efadc5b1d7a596851cf243805eff512de111707f1a",
    ),
];

/// Root CA of the DoD Web Content Filtering (TLS inspection) PKI.
///
/// Provenance (2026-12-11): the self-issued certificate in DISA's
/// Certificates_PKCS7_v5_17_WCF bundle, manifest-verified as above.
pub const PINNED_WCF_ROOTS: &[(&str, &str)] = &[(
    "DoD WCF Root CA 1",
    "9b5212d92d073b1d5e8d672e94d1fb472f46d15aea2ee4d131e5c6436b74b86e",
)];

/// The root pins a bundle of `group` must chain to.
///
/// Every group's roots are pinned, not just DoD's. DISA signs the bundle
/// manifests with individual DoD PKI credentials (an email-signing CAC
/// certificate, not a dedicated code-signing key), so a valid manifest alone
/// only proves "signed by someone holding a DoD certificate". Pinning each
/// group's roots means a forged manifest still cannot introduce a new root.
pub fn pinned_roots(group: Group) -> &'static [(&'static str, &'static str)] {
    match group {
        Group::Dod => PINNED_ROOTS,
        Group::Eca => PINNED_ECA_ROOTS,
        Group::Jitc => PINNED_JITC_ROOTS,
        Group::Wcf => PINNED_WCF_ROOTS,
    }
}

fn pinned_in(pins: &[(&'static str, &'static str)], sha256: &[u8; 32]) -> Option<&'static str> {
    let fp = hex(sha256);
    pins.iter()
        .find(|(_, pin)| *pin == fp)
        .map(|(name, _)| *name)
}

fn pinned_fingerprint(sha256: &[u8; 32]) -> Option<&'static str> {
    pinned_in(PINNED_ROOTS, sha256)
}

/// The DoD root CA certificates, embedded as verification **anchors** only.
///
/// These four public root certs let Fossroot verify a bundle's DISA-signed
/// manifest even when the signing chain's root is not redelivered inside that
/// particular bundle (the case for the ECA/JITC/WCF groups, whose manifests are
/// signed by a DoD PKE credential chaining to a DoD root). Each embedded cert is
/// checked against its pinned fingerprint at load, so a tampered anchor file
/// fails the build's own invariant rather than silently widening trust.
///
/// This is the *only* certificate material Fossroot ships. It never bundles the
/// intermediate/leaf certificates it installs — those always come live from DISA.
const ANCHOR_DER: &[&[u8]] = &[
    include_bytes!("anchors/dod_root_ca_3.cer"),
    include_bytes!("anchors/dod_root_ca_4.cer"),
    include_bytes!("anchors/dod_root_ca_5.cer"),
    include_bytes!("anchors/dod_root_ca_6.cer"),
];

/// Parse the embedded anchors, asserting each matches a pinned fingerprint.
/// Panics only if the shipped anchor files were corrupted — a build-integrity
/// failure, caught by tests, never a runtime-input condition.
pub fn anchor_certs() -> Vec<CertInfo> {
    ANCHOR_DER
        .iter()
        .map(|der| {
            let c = CertInfo::from_der(der).expect("embedded anchor is valid DER");
            assert!(
                pinned_fingerprint(&c.sha256).is_some(),
                "embedded anchor {} does not match a pinned fingerprint",
                c.display_name()
            );
            c
        })
        .collect()
}

/// Outcome of verifying a full bundle.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyReport {
    /// Root CAs the bundle's certificates chain to, by name. Since 0.4.0 every
    /// entry matched the bundle group's pin table (see [`pinned_roots`]).
    pub anchored_roots: Vec<String>,
    /// Number of certificates whose chain + signatures verified.
    pub chained_ok: usize,
    /// True when the CMS manifest signature verified back to a pinned DoD root.
    pub manifest_signed: bool,
    /// CN of the manifest signer, when manifest verification succeeded.
    pub manifest_signer: Option<String>,
    /// True when every root matched a pinned fingerprint (always true since
    /// 0.4.0; kept explicit for `status --json` consumers).
    pub roots_pinned: bool,
}

/// Verify that every certificate in `certs` chains, with valid signatures, to a
/// root pinned for `group`. Self-issued certs must themselves match a pin.
/// Fails closed; returns the names of the roots used.
///
/// SHA-1-signed certificates are rejected, except inside the JITC *test* PKI,
/// which still carries a SHA-1-signed NSS intermediate (and is flagged as not
/// for production use everywhere it is offered).
pub fn verify_chains_pinned(certs: &[CertInfo], group: Group) -> Result<Vec<String>> {
    verify_chains_with_pool(certs, certs, pinned_roots(group), group == Group::Jitc)
}

/// Shared chain walker. `pool` supplies candidate issuers (for CMS signer chains,
/// intermediates can live in the bundle rather than the CMS). Every terminal
/// root must match a fingerprint in `pins`. `allow_sha1` admits
/// sha1WithRSAEncryption certificate signatures.
pub fn verify_chains_with_pool(
    certs: &[CertInfo],
    pool: &[CertInfo],
    pins: &[(&'static str, &'static str)],
    allow_sha1: bool,
) -> Result<Vec<String>> {
    let mut roots = Vec::new();
    for cert in certs {
        if cert.is_self_issued {
            match pinned_in(pins, &cert.sha256) {
                Some(name) => push_unique(&mut roots, name.to_string()),
                None => {
                    return Err(Error::Verify(format!(
                        "self-issued certificate '{}' does not match any pinned root \
                         for this bundle (sha256 {})",
                        cert.display_name(),
                        hex(&cert.sha256)
                    )))
                }
            }
            continue;
        }
        let root = walk_to_root(cert, pool, pins, allow_sha1)?;
        push_unique(&mut roots, root);
    }
    Ok(roots)
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Whether `issuer` may sign other certificates (RFC 5280 section 4.2.1.9 and
/// 4.2.1.3). Pinned trust anchors are exempt: they are trusted by fingerprint,
/// not by their extensions.
fn may_issue(issuer: &CertInfo, pins: &[(&'static str, &'static str)]) -> bool {
    if issuer.is_self_issued && pinned_in(pins, &issuer.sha256).is_some() {
        return true;
    }
    issuer.is_ca && issuer.can_sign_certs
}

/// Walk issuer links (verifying each signature) until a self-issued root is
/// reached; returns that root's pinned name.
///
/// At each hop every subject-matching candidate is tried, so a bundle that
/// carries two certificates with the same subject (a re-keyed CA, a
/// cross-certificate) still finds the one whose key verifies.
fn walk_to_root(
    leaf: &CertInfo,
    pool: &[CertInfo],
    pins: &[(&'static str, &'static str)],
    allow_sha1: bool,
) -> Result<String> {
    let mut current = leaf;
    let mut hops = 0usize;
    loop {
        hops += 1;
        if hops > 10 {
            return Err(Error::Verify(format!(
                "chain for '{}' exceeded 10 hops (possible cycle)",
                leaf.display_name()
            )));
        }
        let mut last_err = None;
        let issuer = pool
            .iter()
            .filter(|c| c.subject == current.issuer)
            .find(|c| {
                if !may_issue(c, pins) {
                    last_err = Some(format!(
                        "'{}' is not a CA certificate (basicConstraints/keyUsage) \
                         and cannot issue '{}'",
                        c.display_name(),
                        current.display_name()
                    ));
                    return false;
                }
                match verify_signature(current, c, allow_sha1) {
                    Ok(()) => true,
                    Err(e) => {
                        last_err = Some(e.to_string());
                        false
                    }
                }
            })
            .ok_or_else(|| {
                Error::Verify(format!(
                    "no certificate in bundle validates '{}' (issuer: {}){}",
                    current.display_name(),
                    current.issuer,
                    last_err.map(|e| format!(": {e}")).unwrap_or_default()
                ))
            })?;
        if issuer.is_self_issued {
            return pinned_in(pins, &issuer.sha256)
                .map(str::to_string)
                .ok_or_else(|| {
                    Error::Verify(format!(
                        "chain for '{}' terminates at unpinned root '{}' (sha256 {})",
                        leaf.display_name(),
                        issuer.display_name(),
                        hex(&issuer.sha256)
                    ))
                });
        }
        current = issuer;
    }
}

// Signature algorithm OIDs.
//
// SHA-1 is accepted only for the CMS manifest signature (`allow_sha1`), never
// for a certificate in a chain. Certificate chains in the bundle use
// SHA-256/384; the manifest is one verification layer among several (chain
// verification and pinned roots do not depend on it).
const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

/// Verify `child`'s signature using `issuer`'s public key.
fn verify_signature(child: &CertInfo, issuer: &CertInfo, allow_sha1: bool) -> Result<()> {
    let cert = Certificate::from_der(&child.der).map_err(|e| Error::Der(e.to_string()))?;
    let tbs = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| Error::Der(e.to_string()))?;
    let sig = cert
        .signature
        .as_bytes()
        .ok_or_else(|| Error::Der("signature BIT STRING has unused bits".into()))?;
    let alg = cert.signature_algorithm.oid.to_string();
    verify_raw_signature(&alg, &tbs, sig, issuer, allow_sha1)
}

/// Verify `signature` over `message` under `signer`'s SubjectPublicKeyInfo.
/// `allow_sha1` admits sha1WithRSAEncryption; only the CMS manifest path sets it.
pub fn verify_raw_signature(
    alg_oid: &str,
    message: &[u8],
    signature: &[u8],
    signer: &CertInfo,
    allow_sha1: bool,
) -> Result<()> {
    if alg_oid == SHA1_WITH_RSA && !allow_sha1 {
        return Err(Error::Verify(format!(
            "SHA-1 signature rejected on a certificate issued by '{}'",
            signer.display_name()
        )));
    }
    let signer_cert = Certificate::from_der(&signer.der).map_err(|e| Error::Der(e.to_string()))?;
    let spki = &signer_cert.tbs_certificate.subject_public_key_info;
    let key_bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| Error::Der("SPKI BIT STRING has unused bits".into()))?;

    let fail = |e: String| {
        Error::Verify(format!(
            "signature check failed (signer '{}', alg {alg_oid}): {e}",
            signer.display_name()
        ))
    };

    match alg_oid {
        SHA1_WITH_RSA | SHA256_WITH_RSA | SHA384_WITH_RSA | SHA512_WITH_RSA => {
            use rsa::pkcs1::DecodeRsaPublicKey;
            let key =
                rsa::RsaPublicKey::from_pkcs1_der(key_bits).map_err(|e| fail(e.to_string()))?;
            let (scheme, hashed): (rsa::pkcs1v15::Pkcs1v15Sign, Vec<u8>) = match alg_oid {
                SHA1_WITH_RSA => (
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<sha1::Sha1>(),
                    sha1::Sha1::digest(message).to_vec(),
                ),
                SHA256_WITH_RSA => (
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha256>(),
                    Sha256::digest(message).to_vec(),
                ),
                SHA384_WITH_RSA => (
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha384>(),
                    Sha384::digest(message).to_vec(),
                ),
                _ => (
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha512>(),
                    Sha512::digest(message).to_vec(),
                ),
            };
            key.verify(scheme, &hashed, signature)
                .map_err(|e| fail(e.to_string()))
        }
        ECDSA_WITH_SHA256 => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bits)
                .map_err(|e| fail(e.to_string()))?;
            let sig =
                p256::ecdsa::Signature::from_der(signature).map_err(|e| fail(e.to_string()))?;
            key.verify_prehash(&Sha256::digest(message), &sig)
                .map_err(|e| fail(e.to_string()))
        }
        ECDSA_WITH_SHA384 => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bits)
                .map_err(|e| fail(e.to_string()))?;
            let sig =
                p384::ecdsa::Signature::from_der(signature).map_err(|e| fail(e.to_string()))?;
            key.verify_prehash(&Sha384::digest(message), &sig)
                .map_err(|e| fail(e.to_string()))
        }
        other => Err(Error::Verify(format!(
            "unsupported signature algorithm {other} on cert signed by '{}'",
            signer.display_name()
        ))),
    }
}

/// A verified checksum manifest: file name → lowercase hex SHA-256.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub checksums: Vec<(String, String)>,
    pub signer: String,
}

/// Verify the DISA CMS-signed `.sha256` manifest and return its checksums.
///
/// Steps (RFC 5652): require a signedData ContentInfo with `id-data` content,
/// extract eContent (the checksum text), and for a SignerInfo: check its
/// content-type and message-digest signed attributes against the eContent,
/// verify the signature over the DER SET OF signed attributes, and require the
/// signer's certificate to chain to a pinned DoD root (intermediates may come
/// from `extra_pool`, i.e. the certificate bundle itself; trust still bottoms
/// out at the pinned fingerprints). The manifest is accepted if any SignerInfo
/// verifies.
///
/// What this does and does not prove: DISA signs these manifests with an
/// individual's DoD PKI email-signing certificate, so a valid signature means
/// "signed by a holder of a DoD-issued certificate". That is why every
/// bundle's roots are additionally pinned (see [`pinned_roots`]).
pub fn verify_manifest(cms_bytes: &[u8], extra_pool: &[CertInfo]) -> Result<Manifest> {
    const ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
    const ID_DATA: &str = "1.2.840.113549.1.7.1";

    let ci = ContentInfo::from_der(cms_bytes)
        .map_err(|e| Error::Der(format!("manifest ContentInfo: {e}")))?;
    if ci.content_type.to_string() != ID_SIGNED_DATA {
        return Err(Error::Verify(format!(
            "manifest is not CMS signedData (content type {})",
            ci.content_type
        )));
    }
    let sd: SignedData = ci
        .content
        .decode_as()
        .map_err(|e| Error::Der(format!("manifest SignedData: {e}")))?;

    // 1. The signed payload (checksum text file).
    let econtent_type = sd.encap_content_info.econtent_type.to_string();
    if econtent_type != ID_DATA {
        return Err(Error::Verify(format!(
            "manifest eContentType is {econtent_type}, expected id-data"
        )));
    }
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| Error::Verify("manifest has no encapsulated content".into()))?;
    let payload: OctetString = econtent
        .decode_as()
        .map_err(|e| Error::Der(format!("manifest eContent: {e}")))?;
    let payload = payload.as_bytes().to_vec();

    // 2. Certificates carried in the CMS.
    let mut cms_certs = Vec::new();
    if let Some(set) = &sd.certificates {
        for choice in set.0.iter() {
            if let CertificateChoices::Certificate(cert) = choice {
                let der = cert.to_der().map_err(|e| Error::Der(e.to_string()))?;
                cms_certs.push(CertInfo::from_parsed(cert, &der));
            }
        }
    }

    // 3. Accept the first SignerInfo that fully verifies.
    let mut last_err = Error::Verify("manifest has no SignerInfo".into());
    for signer_info in sd.signer_infos.0.iter() {
        match verify_signer_info(
            signer_info,
            &payload,
            &econtent_type,
            &cms_certs,
            extra_pool,
        ) {
            Ok(signer) => return parse_checksums(&payload, signer),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn digest_for(alg_oid: &str, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match alg_oid {
        "1.3.14.3.2.26" => sha1::Sha1::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.1" => Sha256::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.2" => Sha384::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.3" => Sha512::digest(data).to_vec(),
        other => {
            return Err(Error::Verify(format!(
                "unsupported manifest digest {other}"
            )))
        }
    })
}

/// Verify one SignerInfo; returns the signer's display name.
fn verify_signer_info(
    signer_info: &cms::signed_data::SignerInfo,
    payload: &[u8],
    econtent_type: &str,
    cms_certs: &[CertInfo],
    extra_pool: &[CertInfo],
) -> Result<String> {
    const ID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
    const ID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

    // Locate the signer's certificate.
    let signer_cert = match &signer_info.sid {
        SignerIdentifier::IssuerAndSerialNumber(isn) => {
            let issuer = isn.issuer.to_string();
            let serial = hex(isn.serial_number.as_bytes());
            cms_certs
                .iter()
                .find(|c| c.issuer == issuer && c.serial == serial)
                .cloned()
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => None,
    }
    .ok_or_else(|| Error::Verify("manifest signer certificate not found in CMS".into()))?;

    // Determine what the signature covers (RFC 5652 section 5.4): the DER SET
    // OF signed attributes when present (with content-type and message-digest
    // cross-checks), or the eContent octets directly when absent.
    let digest_alg = signer_info.digest_alg.oid.to_string();
    let signed_message: Vec<u8> = match signer_info.signed_attrs.as_ref() {
        Some(signed_attrs) => {
            let single_value = |oid: &str, what: &str| {
                let attrs: Vec<_> = signed_attrs
                    .iter()
                    .filter(|a| a.oid.to_string() == oid)
                    .collect();
                match attrs.as_slice() {
                    [attr] if attr.values.len() == 1 => {
                        Ok(attr.values.iter().next().expect("len checked").clone())
                    }
                    [] => Err(Error::Verify(format!("manifest missing {what} attribute"))),
                    _ => Err(Error::Verify(format!(
                        "manifest {what} attribute must be single-valued"
                    ))),
                }
            };
            let ct: der::asn1::ObjectIdentifier = single_value(ID_CONTENT_TYPE, "content-type")?
                .decode_as()
                .map_err(|e| Error::Der(format!("content-type attribute: {e}")))?;
            if ct.to_string() != econtent_type {
                return Err(Error::Verify(
                    "manifest content-type attribute does not match eContentType".into(),
                ));
            }
            let attr_digest: OctetString = single_value(ID_MESSAGE_DIGEST, "message-digest")?
                .decode_as()
                .map_err(|e| Error::Der(format!("message-digest attribute: {e}")))?;
            if attr_digest.as_bytes() != digest_for(&digest_alg, payload)?.as_slice() {
                return Err(Error::Verify(
                    "manifest message-digest attribute does not match eContent".into(),
                ));
            }
            signed_attrs
                .to_der()
                .map_err(|e| Error::Der(format!("signed attrs re-encode: {e}")))?
        }
        None => payload.to_vec(),
    };

    // Verify the signature.
    let sig_alg = match signer_info.signature_algorithm.oid.to_string().as_str() {
        // Bare rsaEncryption in SignerInfo means PKCS#1 v1.5 with the digest alg.
        "1.2.840.113549.1.1.1" => match digest_alg.as_str() {
            "1.3.14.3.2.26" => SHA1_WITH_RSA.to_string(),
            "2.16.840.1.101.3.4.2.1" => SHA256_WITH_RSA.to_string(),
            "2.16.840.1.101.3.4.2.2" => SHA384_WITH_RSA.to_string(),
            "2.16.840.1.101.3.4.2.3" => SHA512_WITH_RSA.to_string(),
            other => other.to_string(),
        },
        other => other.to_string(),
    };
    verify_raw_signature(
        &sig_alg,
        &signed_message,
        signer_info.signature.as_bytes(),
        &signer_cert,
        true,
    )?;

    // The signer must chain to a pinned DoD root. Draw candidate issuers from
    // the CMS, the bundle, and the embedded DoD root anchors; the last ensures
    // the chain can terminate at a pinned root even when that root is not
    // redelivered in this group's bundle (ECA/JITC/WCF).
    let mut pool = cms_certs.to_vec();
    pool.extend_from_slice(extra_pool);
    pool.extend(anchor_certs());
    verify_chains_with_pool(
        std::slice::from_ref(&signer_cert),
        &pool,
        PINNED_ROOTS,
        false,
    )?;
    Ok(signer_cert.display_name())
}

/// Parse "hash  filename" lines of a verified manifest payload.
fn parse_checksums(payload: &[u8], signer: String) -> Result<Manifest> {
    let text = String::from_utf8_lossy(payload);
    let mut checksums = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(name)) = (parts.next(), parts.next()) {
            checksums.push((
                name.trim_start_matches('*').to_string(),
                hash.to_lowercase(),
            ));
        }
    }
    if checksums.is_empty() {
        return Err(Error::Verify("manifest contained no checksums".into()));
    }
    Ok(Manifest { checksums, signer })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_has_pins_and_they_are_hex_sha256() {
        for g in Group::ALL {
            let pins = pinned_roots(g);
            assert!(!pins.is_empty(), "{g:?} has no pinned roots");
            for (name, fp) in pins {
                assert_eq!(fp.len(), 64, "{name}: pin must be 64 hex chars");
                assert!(fp
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
            }
        }
    }

    #[test]
    fn pins_are_unique_across_groups() {
        let mut all: Vec<&str> = Group::ALL
            .iter()
            .flat_map(|g| pinned_roots(*g).iter().map(|(_, fp)| *fp))
            .collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n, "a fingerprint is pinned twice");
    }

    #[test]
    fn dod_anchors_chain_only_under_dod_pins() {
        let anchors = anchor_certs();
        assert!(verify_chains_pinned(&anchors, Group::Dod).is_ok());
        for g in [Group::Eca, Group::Jitc, Group::Wcf] {
            assert!(
                verify_chains_pinned(&anchors, g).is_err(),
                "DoD roots must not satisfy the {g:?} pins"
            );
        }
    }

    #[test]
    fn sha1_rejected_outside_manifest() {
        let anchor = &anchor_certs()[0];
        let err = verify_raw_signature(SHA1_WITH_RSA, b"x", b"y", anchor, false).unwrap_err();
        assert!(err.to_string().contains("SHA-1"));
    }

    #[test]
    fn rejects_non_cms_manifest() {
        assert!(verify_manifest(b"not der", &[]).is_err());
    }
}
