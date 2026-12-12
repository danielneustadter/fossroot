//! Fossroot core: fetch, verify, parse, and diff DoD PKI CA certificate bundles.
//!
//! Trust model:
//! - Certificate bundles are always fetched live from DISA's official distribution
//!   point (or supplied by the user as a file). No certificates ship in this crate
//!   except the four public DoD root CAs used as verification anchors.
//! - The bundle's CMS-signed checksum manifest must verify to a pinned DoD root,
//!   and the certificate file's SHA-256 must match it.
//! - Every certificate in a bundle must chain (with signature verification, and
//!   only through CA certificates) to a root whose SHA-256 fingerprint is pinned
//!   for that bundle's group in [`verify::pinned_roots`], or the bundle is
//!   rejected. A new root can therefore never arrive through a bundle alone.
pub mod bundle;
pub mod certs;
pub mod diff;
pub mod store;
pub mod verify;

pub use bundle::{Bundle, FetchOptions, Group, DOD_BUNDLE_URL};
pub use certs::CertInfo;
pub use diff::{CertStatus, DiffEntry, DiffReport};
pub use store::{
    is_elevated, platform_info, InstalledCert, Location, PlatformInfo, StoreKind, SystemStore,
    TrustStore,
};

/// Errors produced by fossroot-core.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("network error fetching bundle: {0}")]
    Network(String),
    #[error("bundle zip error: {0}")]
    Zip(String),
    #[error("bundle is missing expected file: {0}")]
    MissingFile(String),
    #[error("ASN.1/DER parse error: {0}")]
    Der(String),
    #[error("bundle verification failed: {0}")]
    Verify(String),
    #[error("certificate store error: {0}")]
    Store(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
