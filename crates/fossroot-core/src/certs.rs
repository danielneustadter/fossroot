//! Parsing PKCS#7 bundles and X.509 certificates into [`CertInfo`].

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, Encode};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use x509_cert::Certificate;

use crate::{Error, Result};

/// A parsed certificate plus everything Fossroot needs to reason about it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    /// Unix seconds.
    pub not_before: i64,
    /// Unix seconds.
    pub not_after: i64,
    /// SHA-1 of the DER encoding — the "thumbprint" Windows uses to identify certs.
    #[serde(serialize_with = "ser_hex")]
    pub sha1: [u8; 20],
    /// SHA-256 of the DER encoding.
    #[serde(serialize_with = "ser_hex")]
    pub sha256: [u8; 32],
    /// Subject == issuer (candidate trust anchor).
    pub is_self_issued: bool,
    /// basicConstraints is present with cA = TRUE.
    #[serde(skip)]
    pub is_ca: bool,
    /// keyUsage is absent, or present and includes keyCertSign.
    #[serde(skip)]
    pub can_sign_certs: bool,
    #[serde(skip)]
    pub der: Vec<u8>,
}

fn ser_hex<S: serde::Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&hex(bytes))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl CertInfo {
    pub fn from_der(der_bytes: &[u8]) -> Result<Self> {
        let cert = Certificate::from_der(der_bytes).map_err(|e| Error::Der(e.to_string()))?;
        Ok(Self::from_parsed(&cert, der_bytes))
    }

    pub fn from_parsed(cert: &Certificate, der_bytes: &[u8]) -> Self {
        let tbs = &cert.tbs_certificate;
        let subject = tbs.subject.to_string();
        let issuer = tbs.issuer.to_string();
        let (is_ca, can_sign_certs) = ca_capability(cert);
        CertInfo {
            is_ca,
            can_sign_certs,
            is_self_issued: subject == issuer,
            subject,
            issuer,
            serial: hex(tbs.serial_number.as_bytes()),
            not_before: tbs.validity.not_before.to_unix_duration().as_secs() as i64,
            not_after: tbs.validity.not_after.to_unix_duration().as_secs() as i64,
            sha1: Sha1::digest(der_bytes).into(),
            sha256: Sha256::digest(der_bytes).into(),
            der: der_bytes.to_vec(),
        }
    }

    /// Common name if present, else the full subject DN.
    pub fn display_name(&self) -> String {
        self.subject
            .split(',')
            .map(str::trim)
            .find_map(|part| part.strip_prefix("CN="))
            .unwrap_or(&self.subject)
            .to_string()
    }

    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.not_after < now_unix
    }
}

/// Read basicConstraints (2.5.29.19) and keyUsage (2.5.29.15). An extension
/// that fails to decode counts as "not a CA", which fails closed.
fn ca_capability(cert: &Certificate) -> (bool, bool) {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
    let mut is_ca = false;
    let mut can_sign = true;
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        match ext.extn_id.to_string().as_str() {
            "2.5.29.19" => {
                is_ca = BasicConstraints::from_der(ext.extn_value.as_bytes())
                    .map(|bc| bc.ca)
                    .unwrap_or(false);
            }
            "2.5.29.15" => {
                can_sign = KeyUsage::from_der(ext.extn_value.as_bytes())
                    .map(|ku| ku.key_cert_sign())
                    .unwrap_or(false);
            }
            _ => {}
        }
    }
    (is_ca, can_sign)
}

/// Upper bound on certificates in one bundle. The largest DISA bundle (JITC)
/// carries under 100; this only stops a hostile file from making chain
/// building quadratic in an absurd count.
pub const MAX_BUNDLE_CERTS: usize = 2000;

/// Extract every certificate from a PKCS#7/CMS SignedData blob (DER or PEM).
pub fn parse_p7b(bytes: &[u8]) -> Result<Vec<CertInfo>> {
    let der_bytes = maybe_pem_to_der(bytes)?;
    let ci =
        ContentInfo::from_der(&der_bytes).map_err(|e| Error::Der(format!("ContentInfo: {e}")))?;
    let sd: SignedData = ci
        .content
        .decode_as()
        .map_err(|e| Error::Der(format!("SignedData: {e}")))?;
    let Some(cert_set) = &sd.certificates else {
        return Ok(Vec::new());
    };
    if cert_set.0.len() > MAX_BUNDLE_CERTS {
        return Err(Error::Verify(format!(
            "bundle has {} certificates (limit {MAX_BUNDLE_CERTS})",
            cert_set.0.len()
        )));
    }
    let mut out = Vec::new();
    for choice in cert_set.0.iter() {
        if let CertificateChoices::Certificate(cert) = choice {
            let der = cert.to_der().map_err(|e| Error::Der(e.to_string()))?;
            out.push(CertInfo::from_parsed(cert, &der));
        }
    }
    Ok(out)
}

/// Accept PEM ("-----BEGIN PKCS7-----" / "-----BEGIN CMS-----") or raw DER.
fn maybe_pem_to_der(bytes: &[u8]) -> Result<Vec<u8>> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) if t.contains("-----BEGIN") => t,
        _ => return Ok(bytes.to_vec()),
    };
    let b64: String = text
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| Error::Der(format!("PEM base64: {e}")))
}

pub fn format_unix(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// Encode a DER certificate as a PEM `CERTIFICATE` block (64-char lines).
pub fn to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Decode every `CERTIFICATE` block in concatenated PEM text, as produced by
/// `security find-certificate -a -p`. Blocks that fail to decode are skipped.
pub fn pem_certificates(text: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(b64) = body.take() {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    out.push(der);
                }
            }
        } else if let Some(b64) = body.as_mut() {
            b64.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod pem_tests {
    use super::*;

    #[test]
    fn pem_certificates_roundtrips_concatenated_blocks() {
        let text = format!(
            "noise\n{}{}\r\n-----BEGIN CERTIFICATE-----\n!!!not base64\n-----END CERTIFICATE-----\n",
            to_pem(&[1, 2, 3]),
            to_pem(&[0xAB; 100]).replace('\n', "\r\n"),
        );
        assert_eq!(
            pem_certificates(&text),
            vec![vec![1, 2, 3], vec![0xAB; 100]]
        );
        assert!(pem_certificates("").is_empty());
    }
}
