//! macOS trust-store backend (keychain + trust settings).
//!
//! On macOS a CA certificate is trusted by being present in a keychain *and*
//! (for roots) having explicit trust settings. Fossroot uses the login keychain
//! for the per-user case ([`Location::CurrentUser`]) and the system keychain
//! for the machine-wide case ([`Location::LocalMachine`], which requires admin).
//!
//! Both logical stores map to the same keychain; a listed certificate is
//! classified as ROOT or CA by whether it is self-issued, so the shared
//! [`crate::diff`] logic still works. An intermediate counts as "installed"
//! once it is in the keychain: it is trusted transitively through its root and
//! carries no settings of its own. A root counts as installed only when it is
//! in the keychain *and* has trust settings in the matching domain (user for
//! the login keychain, admin for the System keychain). A root whose
//! trust-settings step failed is present but untrusted, so it is reported
//! missing and the next `install` repairs it (re-adding is idempotent). Trust
//! settings are applied at add time and stripped again at remove time.
//!
//! Enumeration and removal operate on the *keychain itself*
//! (`SecItemCopyMatching` scoped to the target keychain), never on
//! `SecTrustSettingsCopyCertificates`. Trust-settings enumeration only yields
//! certificates that carry explicit settings — which intermediates never have —
//! and returns detached `SecCertificateRef`s that `SecItemDelete` rejects with
//! "the specified item is no longer valid". A keychain-scoped item search
//! returns live keychain items that enumerate and delete correctly.

use core_foundation::base::TCFType;
use core_foundation_sys::base::OSStatus;
use security_framework::certificate::SecCertificate;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::trust_settings::{Domain, TrustSettings};
use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, SecCertificateRef};
use security_framework_sys::trust_settings::SecTrustSettingsDomain;

use crate::certs::CertInfo;
use crate::store::{InstalledCert, Location, StoreKind, SystemStore, TrustStore};
use crate::{Error, Result};

pub struct MacStore;

const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

// `SecTrustSettingsRemoveTrustSettings` has been public Security.framework API
// since macOS 10.3 but is not bound by security-framework-sys; declare it here
// so removal of a root also clears its trust-settings residue. (The Windows
// backend likewise binds platform FFI directly where safe wrappers fall short.)
extern "C" {
    fn SecTrustSettingsRemoveTrustSettings(
        certificate: SecCertificateRef,
        domain: SecTrustSettingsDomain,
    ) -> OSStatus;
}

/// Remove a root's *admin*-domain trust settings via `/usr/bin/security`.
///
/// `SecTrustSettingsRemoveTrustSettings` on the admin domain makes securityd
/// ask the console user to authorize the change through SecurityAgent, even
/// when the caller is root. With nobody at the screen (ssh, MDM, CI) that
/// prompt never resolves and `sudo fossroot remove --machine` blocked forever
/// (sampled in CI: stuck in `SecTrustSettingsXPCWrite`). Apple's own
/// `security remove-trusted-cert -d`, run as root, makes the same change
/// without a prompt, so the admin domain is delegated to it.
fn remove_admin_trust_settings(der: &[u8], sha1: &[u8; 20]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = std::env::temp_dir().join(format!(
        "fossroot-{}-{}.cer",
        crate::certs::hex(sha1),
        std::process::id()
    ));
    // create_new: never follow or reuse a file someone else placed there.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Error::Store(format!("creating {}: {e}", path.display())))?;
    let written = file.write_all(der);
    drop(file);
    let output = written.and_then(|()| {
        std::process::Command::new("/usr/bin/security")
            .args(["remove-trusted-cert", "-d"])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .output()
    });
    let _ = std::fs::remove_file(&path);
    let output =
        output.map_err(|e| Error::Store(format!("running security remove-trusted-cert: {e}")))?;
    if !output.status.success() {
        return Err(Error::Store(format!(
            "security remove-trusted-cert -d failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn keychain_for(location: Location) -> Result<SecKeychain> {
    match location {
        Location::CurrentUser => {
            SecKeychain::default().map_err(|e| Error::Store(format!("open login keychain: {e}")))
        }
        Location::LocalMachine => SecKeychain::open(SYSTEM_KEYCHAIN)
            .map_err(|e| Error::Store(format!("open system keychain: {e}"))),
    }
}

fn domain_for(location: Location) -> Domain {
    match location {
        Location::CurrentUser => Domain::User,
        Location::LocalMachine => Domain::Admin,
    }
}

/// Every certificate item in `keychain`, as live keychain-backed references.
///
/// `SecItemCopyMatching` reports an empty result set as `errSecItemNotFound`;
/// for enumeration that means "no certificates", not a failure.
fn keychain_certificates(keychain: &SecKeychain) -> Result<Vec<SecCertificate>> {
    let mut opts = ItemSearchOptions::new();
    opts.keychains(std::slice::from_ref(keychain));
    opts.class(ItemClass::certificate());
    opts.load_refs(true);
    opts.limit(Limit::All);
    let results = match opts.search() {
        Ok(results) => results,
        Err(e) if e.code() == errSecItemNotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Store(format!("search keychain: {e}"))),
    };
    Ok(results
        .into_iter()
        .filter_map(|r| match r {
            SearchResult::Ref(Reference::Certificate(c)) => Some(c),
            _ => None,
        })
        .collect())
}

/// SHA-1 thumbprints of every certificate with explicit trust settings in
/// `domain`. Used only to decide whether a keychain root is actually trusted;
/// the detached references this enumeration yields are never deleted (see the
/// module docs).
fn trusted_sha1s(domain: Domain) -> Result<Vec<[u8; 20]>> {
    let settings = TrustSettings::new(domain)
        .iter()
        .map_err(|e| Error::Store(format!("read trust settings: {e}")))?;
    Ok(settings
        .filter_map(|cert| CertInfo::from_der(&cert.to_der()).ok())
        .map(|info| info.sha1)
        .collect())
}

impl TrustStore for MacStore {
    fn list(&self, store: SystemStore) -> Result<Vec<InstalledCert>> {
        let keychain = keychain_for(store.location)?;
        let trusted = match store.kind {
            StoreKind::Root => trusted_sha1s(domain_for(store.location))?,
            StoreKind::Ca => Vec::new(),
        };
        let mut out = Vec::new();
        for cert in keychain_certificates(&keychain)? {
            let der = cert.to_der();
            if let Ok(info) = CertInfo::from_der(&der) {
                let matches = match store.kind {
                    // A root without trust settings is in the keychain but not
                    // trusted (its trust step failed or was undone): report it
                    // missing so `install` re-applies the settings.
                    StoreKind::Root => info.is_self_issued && trusted.contains(&info.sha1),
                    StoreKind::Ca => !info.is_self_issued,
                };
                if matches {
                    out.push(InstalledCert {
                        subject: info.subject,
                        sha1: info.sha1,
                        not_after: info.not_after,
                    });
                }
            }
        }
        Ok(out)
    }

    fn add(&self, store: SystemStore, der: &[u8]) -> Result<()> {
        let cert =
            SecCertificate::from_der(der).map_err(|e| Error::Store(format!("parse cert: {e}")))?;
        let keychain = keychain_for(store.location)?;
        // Import into the keychain. Idempotent: a certificate that is already
        // there (errSecDuplicateItem) still gets its trust settings below,
        // which is how `install` repairs a root whose earlier trust step failed.
        if let Err(e) = cert.add_to_keychain(Some(keychain)) {
            if e.code() != errSecDuplicateItem {
                return Err(Error::Store(format!("add to keychain: {e}")));
            }
        }
        // Self-issued roots need explicit trust settings; intermediates are
        // trusted transitively once their root is, so leave their settings
        // at the default.
        let info = CertInfo::from_der(der)?;
        if info.is_self_issued {
            let settings = TrustSettings::new(domain_for(store.location));
            settings
                .set_trust_settings_always(&cert)
                .map_err(|e| Error::Store(format!("set trust settings: {e}")))?;
        }
        Ok(())
    }

    fn remove_by_sha1(&self, store: SystemStore, sha1: &[u8; 20]) -> Result<bool> {
        let keychain = keychain_for(store.location)?;
        for cert in keychain_certificates(&keychain)? {
            let der = cert.to_der();
            let Ok(info) = CertInfo::from_der(&der) else {
                continue;
            };
            if &info.sha1 != sha1 {
                continue;
            }
            // Strip explicit trust settings first so removal leaves no residue
            // in the trust-settings domain. Admin-domain settings are matched
            // by certificate hash, so leftovers would keep trusting the root
            // whenever a server presents it, even after it leaves the keychain.
            match store.location {
                Location::LocalMachine => {
                    // Intermediates carry no settings: only call out for roots
                    // that actually have admin trust settings.
                    if trusted_sha1s(Domain::Admin)?.contains(sha1) {
                        remove_admin_trust_settings(&der, sha1)?;
                    }
                }
                Location::CurrentUser => {
                    // Intermediates have none, so errSecItemNotFound is
                    // expected and fine.
                    let status = unsafe {
                        SecTrustSettingsRemoveTrustSettings(
                            cert.as_concrete_TypeRef(),
                            SecTrustSettingsDomain::from(Domain::User),
                        )
                    };
                    if status != 0 && status != errSecItemNotFound {
                        return Err(Error::Store(format!(
                            "remove trust settings: OSStatus {status}"
                        )));
                    }
                }
            }
            cert.delete()
                .map_err(|e| Error::Store(format!("delete cert: {e}")))?;
            return Ok(true);
        }
        Ok(false)
    }

    fn probe_write(&self, store: SystemStore) -> Result<()> {
        keychain_for(store.location)?;
        if store.location == Location::LocalMachine {
            // Opening a keychain handle succeeds for everyone; what actually
            // gates writes to the System keychain is file permission on the
            // keychain database (root:wheel). Open it for writing without
            // truncating: a cheap, non-mutating check that fails with EACCES
            // for a non-root process before any work is planned.
            std::fs::OpenOptions::new()
                .write(true)
                .open(SYSTEM_KEYCHAIN)
                .map_err(|e| Error::Store(format!("{SYSTEM_KEYCHAIN} is not writable: {e}")))?;
        }
        Ok(())
    }
}
