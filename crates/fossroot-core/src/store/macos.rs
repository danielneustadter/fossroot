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
//! # Login keychain: Security.framework
//!
//! Enumeration and removal operate on the *keychain itself*
//! (`SecItemCopyMatching` scoped to the target keychain), never on
//! `SecTrustSettingsCopyCertificates`. Trust-settings enumeration only yields
//! certificates that carry explicit settings — which intermediates never have —
//! and returns detached `SecCertificateRef`s that `SecItemDelete` rejects with
//! "the specified item is no longer valid". A keychain-scoped item search
//! returns live keychain items that enumerate and delete correctly.
//!
//! # System keychain: `/usr/bin/security`
//!
//! Changing *admin* trust settings is governed by the authorization right
//! `com.apple.trust-settings.admin` ("entitled" or "authenticate-admin"; root
//! gets no exemption). Apple's `security` tool holds the entitlement, so run
//! as root it changes admin trust settings without a prompt, which is why the
//! machine location lists, adds, trusts, untrusts and deletes through
//! `/usr/bin/security`. Reading trust settings in-process is harmless.
//!
//! One change still needs a person even then: removing the *last* admin
//! trust-settings entry (emptying the admin domain). SecurityAgent waits for
//! the console user, and with nobody at the screen (ssh, MDM, CI)
//! `sudo fossroot remove --machine` used to block forever on the last root;
//! every admin trust change queued behind it blocked too. Verified in CI:
//! whichever root is last hangs, and the others never do. So the last entry
//! is never removed: it is overwritten with the neutral result
//! `unspecified` (no trust granted, no prompt), and the certificate itself is
//! deleted. A root therefore counts as trusted only when its settings
//! actually grant trust, never merely because an entry exists. As a last
//! line of defence every `security` call has a deadline; one that expires
//! stops all further System keychain changes in this process with a clear
//! error instead of hanging.

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::TCFType;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::OSStatus;
use security_framework::certificate::SecCertificate;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::trust_settings::{Domain, TrustSettings};
use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, SecCertificateRef};
use security_framework_sys::trust_settings::SecTrustSettingsCopyTrustSettings;
use security_framework_sys::trust_settings::SecTrustSettingsDomain;

use crate::certs::{hex, pem_certificates, CertInfo};
use crate::store::{InstalledCert, Location, StoreKind, SystemStore, TrustStore};
use crate::{Error, Result};

pub struct MacStore;

const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
const SECURITY_TOOL: &str = "/usr/bin/security";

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

/// A certificate with explicit trust settings in some domain.
struct TrustEntry {
    sha1: [u8; 20],
    /// The settings make it a trust anchor (not merely `unspecified`).
    grants: bool,
}

/// Every certificate with explicit trust settings in `domain`. Used only to
/// decide whether a keychain root is actually trusted; the detached
/// references this enumeration yields are never deleted (see the module
/// docs).
fn trust_entries(domain: Domain) -> Result<Vec<TrustEntry>> {
    let certs = TrustSettings::new(domain)
        .iter()
        .map_err(|e| Error::Store(format!("read trust settings: {e}")))?;
    Ok(certs
        .filter_map(|cert| {
            let info = CertInfo::from_der(&cert.to_der()).ok()?;
            Some(TrustEntry {
                sha1: info.sha1,
                grants: grants_trust(&cert, domain),
            })
        })
        .collect())
}

/// Whether `cert`'s settings in `domain` make it a trust anchor for any use.
///
/// An *empty* settings array means "always trust as root" (what
/// `add-trusted-cert -r trustRoot` without `-p` writes); otherwise any entry
/// whose result is TrustRoot or TrustAsRoot grants trust, and an entry without
/// a result defaults to TrustRoot. `unspecified` and `deny` entries do not.
/// (`TrustSettings::tls_trust_settings_for_certificate` cannot tell an empty
/// array from an unspecified-only one: it returns `None` for both.)
fn grants_trust(cert: &SecCertificate, domain: Domain) -> bool {
    const TRUST_ROOT: i64 = 1; // kSecTrustSettingsResultTrustRoot
    const TRUST_AS_ROOT: i64 = 2; // kSecTrustSettingsResultTrustAsRoot
    let mut array: CFArrayRef = std::ptr::null();
    let status = unsafe {
        SecTrustSettingsCopyTrustSettings(
            cert.as_concrete_TypeRef(),
            SecTrustSettingsDomain::from(domain),
            &mut array,
        )
    };
    if status != 0 || array.is_null() {
        return false;
    }
    let settings: CFArray<CFDictionary> = unsafe { CFArray::wrap_under_create_rule(array) };
    if settings.is_empty() {
        return true;
    }
    let result_key = CFString::from_static_string("kSecTrustSettingsResult");
    settings.iter().any(|entry| {
        let result = entry
            .find(result_key.as_CFTypeRef().cast())
            .map(|n| unsafe { CFNumber::wrap_under_get_rule((*n).cast()) })
            .and_then(|n| n.to_i64())
            .unwrap_or(TRUST_ROOT);
        result == TRUST_ROOT || result == TRUST_AS_ROOT
    })
}

/// Thumbprints whose settings in `domain` actually grant trust.
fn trusted_sha1s(domain: Domain) -> Result<Vec<[u8; 20]>> {
    Ok(trust_entries(domain)?
        .into_iter()
        .filter(|e| e.grants)
        .map(|e| e.sha1)
        .collect())
}

/// Keep `info` if it belongs in `kind`: a root only with trust settings (a
/// root without them is in the keychain but untrusted, so `install` must
/// re-apply them), an intermediate whenever it is present.
fn classify(info: CertInfo, kind: StoreKind, trusted: &[[u8; 20]]) -> Option<InstalledCert> {
    let matches = match kind {
        StoreKind::Root => info.is_self_issued && trusted.contains(&info.sha1),
        StoreKind::Ca => !info.is_self_issued,
    };
    matches.then_some(InstalledCert {
        subject: info.subject,
        sha1: info.sha1,
        not_after: info.not_after,
    })
}

// ---------------------------------------------------------------------------
// System keychain, via /usr/bin/security (see module docs for why).
// ---------------------------------------------------------------------------

/// How long one `security` call may take. Real calls finish in well under a
/// second; only one waiting for an authorization dialog takes longer.
const SECURITY_DEADLINE: Duration = Duration::from_secs(120);

/// Set once a `security` call missed its deadline. macOS queues every later
/// admin trust change behind the pending dialog, so stop instead of waiting
/// the full deadline again for each certificate.
static SECURITY_BLOCKED: AtomicBool = AtomicBool::new(false);

fn blocked_error() -> Error {
    Error::Store(format!(
        "macOS is waiting for someone to approve a trust-settings change and \
         nobody answered within {}s (is an authorization dialog open on the \
         Mac's screen?). Fossroot stopped changing the System keychain; approve \
         or cancel the dialog, or re-run from a logged-in session.",
        SECURITY_DEADLINE.as_secs()
    ))
}

/// Run `security` with stdin closed and output captured, giving up (and
/// killing it) after [`SECURITY_DEADLINE`].
fn security<I, S>(args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    if SECURITY_BLOCKED.load(Ordering::SeqCst) {
        return Err(blocked_error());
    }
    let spawn_err = |e: std::io::Error| Error::Store(format!("running {SECURITY_TOOL}: {e}"));
    let mut child = Command::new(SECURITY_TOOL)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(spawn_err)?;
    // Drain both pipes concurrently: `find-certificate -a -p` prints more
    // than a pipe buffer holds, and would otherwise block before exiting.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let deadline = Instant::now() + SECURITY_DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(spawn_err)? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            SECURITY_BLOCKED.store(true, Ordering::SeqCst);
            return Err(blocked_error());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ok(Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn check(output: Output, what: &str) -> Result<Output> {
    if output.status.success() {
        Ok(output)
    } else {
        Err(Error::Store(format!(
            "security {what} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Write `der` to a fresh private temp file, hand its path to `f`, and delete
/// it afterwards. `security` reads certificates from files only.
fn with_cert_file<T>(der: &[u8], f: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let info = CertInfo::from_der(der)?;
    let path = std::env::temp_dir().join(format!(
        "fossroot-{}-{}.cer",
        hex(&info.sha1),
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
    let result = written
        .map_err(|e| Error::Store(format!("writing {}: {e}", path.display())))
        .and_then(|()| f(&path));
    let _ = std::fs::remove_file(&path);
    result
}

/// Every certificate in the System keychain, as DER.
fn system_certificates() -> Result<Vec<Vec<u8>>> {
    let out = security(["find-certificate", "-a", "-p", SYSTEM_KEYCHAIN])?;
    // An empty keychain makes find-certificate exit non-zero with no output;
    // that is "no certificates", not a failure.
    if !out.status.success() && out.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let out = check(out, "find-certificate")?;
    Ok(pem_certificates(&String::from_utf8_lossy(&out.stdout)))
}

fn system_contains(sha1: &[u8; 20]) -> Result<bool> {
    Ok(system_certificates()?
        .iter()
        .filter_map(|der| CertInfo::from_der(der).ok())
        .any(|info| &info.sha1 == sha1))
}

fn system_list(kind: StoreKind) -> Result<Vec<InstalledCert>> {
    let trusted = match kind {
        StoreKind::Root => trusted_sha1s(Domain::Admin)?,
        StoreKind::Ca => Vec::new(),
    };
    Ok(system_certificates()?
        .iter()
        .filter_map(|der| CertInfo::from_der(der).ok())
        .filter_map(|info| classify(info, kind, &trusted))
        .collect())
}

fn system_add(der: &[u8]) -> Result<()> {
    let info = CertInfo::from_der(der)?;
    with_cert_file(der, |path| {
        if info.is_self_issued {
            // Adds to the keychain if absent (an existing copy is fine) and
            // sets admin "always trust as root" settings: also how `install`
            // repairs a root whose trust settings are missing.
            let mut args: Vec<&OsStr> = ["add-trusted-cert", "-d", "-r", "trustRoot", "-k"]
                .iter()
                .map(OsStr::new)
                .collect();
            args.push(OsStr::new(SYSTEM_KEYCHAIN));
            args.push(path.as_os_str());
            check(security(args)?, "add-trusted-cert")?;
        } else {
            // Intermediates need no trust settings. A failure because the
            // certificate is already there is success; decide that from the
            // keychain itself, not from the (localized) error text.
            let out = security([
                OsStr::new("add-certificates"),
                OsStr::new("-k"),
                OsStr::new(SYSTEM_KEYCHAIN),
                path.as_os_str(),
            ])?;
            if !out.status.success() && !system_contains(&info.sha1)? {
                check(out, "add-certificates")?;
            }
        }
        Ok(())
    })
}

fn system_remove(sha1: &[u8; 20]) -> Result<bool> {
    let Some(der) = system_certificates()?
        .into_iter()
        .find(|der| CertInfo::from_der(der).is_ok_and(|i| &i.sha1 == sha1))
    else {
        return Ok(false);
    };
    // Revoke admin trust first. Trust settings match by certificate hash, so
    // a leftover grant would keep trusting the root whenever a server
    // presents it, even after it leaves the keychain. Intermediates carry
    // none.
    let entries = trust_entries(Domain::Admin)?;
    if entries.iter().any(|e| &e.sha1 == sha1 && e.grants) {
        with_cert_file(&der, |path| {
            let out = if entries.len() > 1 {
                security([
                    OsStr::new("remove-trusted-cert"),
                    OsStr::new("-d"),
                    path.as_os_str(),
                ])?
            } else {
                // The last admin entry: removing it needs a person at the
                // screen (module docs). Overwrite it with the neutral
                // result instead; it grants nothing.
                security([
                    OsStr::new("add-trusted-cert"),
                    OsStr::new("-d"),
                    OsStr::new("-r"),
                    OsStr::new("unspecified"),
                    OsStr::new("-k"),
                    OsStr::new(SYSTEM_KEYCHAIN),
                    path.as_os_str(),
                ])?
            };
            check(out, "revoke admin trust").map(drop)
        })?;
    }
    let thumbprint = hex(sha1).to_uppercase();
    check(
        security([
            "delete-certificate",
            "-Z",
            thumbprint.as_str(),
            SYSTEM_KEYCHAIN,
        ])?,
        "delete-certificate",
    )?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Login keychain, via Security.framework.
// ---------------------------------------------------------------------------

fn login_keychain() -> Result<SecKeychain> {
    SecKeychain::default().map_err(|e| Error::Store(format!("open login keychain: {e}")))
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

fn login_list(kind: StoreKind) -> Result<Vec<InstalledCert>> {
    let keychain = login_keychain()?;
    let trusted = match kind {
        StoreKind::Root => trusted_sha1s(Domain::User)?,
        StoreKind::Ca => Vec::new(),
    };
    Ok(keychain_certificates(&keychain)?
        .iter()
        .filter_map(|cert| CertInfo::from_der(&cert.to_der()).ok())
        .filter_map(|info| classify(info, kind, &trusted))
        .collect())
}

fn login_add(der: &[u8]) -> Result<()> {
    let cert =
        SecCertificate::from_der(der).map_err(|e| Error::Store(format!("parse cert: {e}")))?;
    // Import into the keychain. Idempotent: a certificate that is already
    // there (errSecDuplicateItem) still gets its trust settings below, which
    // is how `install` repairs a root whose earlier trust step failed.
    if let Err(e) = cert.add_to_keychain(Some(login_keychain()?)) {
        if e.code() != errSecDuplicateItem {
            return Err(Error::Store(format!("add to keychain: {e}")));
        }
    }
    // Self-issued roots need explicit trust settings; intermediates are
    // trusted transitively once their root is, so leave their settings at the
    // default.
    if CertInfo::from_der(der)?.is_self_issued {
        TrustSettings::new(Domain::User)
            .set_trust_settings_always(&cert)
            .map_err(|e| Error::Store(format!("set trust settings: {e}")))?;
    }
    Ok(())
}

fn login_remove(sha1: &[u8; 20]) -> Result<bool> {
    let keychain = login_keychain()?;
    for cert in keychain_certificates(&keychain)? {
        if !CertInfo::from_der(&cert.to_der()).is_ok_and(|i| &i.sha1 == sha1) {
            continue;
        }
        // Strip explicit trust settings first so removal leaves no residue.
        // Intermediates have none, so errSecItemNotFound is expected and fine.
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
        cert.delete()
            .map_err(|e| Error::Store(format!("delete cert: {e}")))?;
        return Ok(true);
    }
    Ok(false)
}

impl TrustStore for MacStore {
    fn list(&self, store: SystemStore) -> Result<Vec<InstalledCert>> {
        match store.location {
            Location::CurrentUser => login_list(store.kind),
            Location::LocalMachine => system_list(store.kind),
        }
    }

    fn add(&self, store: SystemStore, der: &[u8]) -> Result<()> {
        match store.location {
            Location::CurrentUser => login_add(der),
            Location::LocalMachine => system_add(der),
        }
    }

    fn remove_by_sha1(&self, store: SystemStore, sha1: &[u8; 20]) -> Result<bool> {
        match store.location {
            Location::CurrentUser => login_remove(sha1),
            Location::LocalMachine => system_remove(sha1),
        }
    }

    fn probe_write(&self, store: SystemStore) -> Result<()> {
        match store.location {
            Location::CurrentUser => login_keychain().map(drop),
            Location::LocalMachine => {
                // What gates writes to the System keychain is file permission
                // on the keychain database (root:wheel). Open it for writing
                // without truncating: a cheap, non-mutating check that fails
                // with EACCES for a non-root process before any work is
                // planned. (No keychain API here: see the module docs.)
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(SYSTEM_KEYCHAIN)
                    .map(drop)
                    .map_err(|e| Error::Store(format!("{SYSTEM_KEYCHAIN} is not writable: {e}")))
            }
        }
    }
}
