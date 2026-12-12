//! Windows CryptoAPI trust-store backend (ROOT / CA system stores).

use windows::Win32::Security::Cryptography::{
    CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore,
    CertEnumCertificatesInStore, CertFindCertificateInStore, CertOpenStore, CERT_CONTEXT,
    CERT_FIND_SHA1_HASH, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_OPEN_EXISTING_FLAG,
    CERT_STORE_PROV_SYSTEM_REGISTRY_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CRYPT_INTEGER_BLOB, HCERTSTORE, HCRYPTPROV_LEGACY,
    X509_ASN_ENCODING,
};

use crate::certs::CertInfo;
use crate::store::{InstalledCert, Location, StoreKind, SystemStore, TrustStore};
use crate::{Error, Result};

pub struct WindowsStore;

// wincrypt.h: CERT_SYSTEM_STORE_<ID> << CERT_SYSTEM_STORE_LOCATION_SHIFT (16).
// Not exported by the windows crate.
const CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY: u32 = 8 << 16;
const CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE: u32 = 9 << 16;

struct OpenStore(HCERTSTORE);

impl Drop for OpenStore {
    fn drop(&mut self) {
        unsafe {
            let _ = CertCloseStore(self.0, 0);
        }
    }
}

fn open(store: SystemStore, readonly: bool) -> Result<OpenStore> {
    open_at(
        store,
        match store.location {
            Location::CurrentUser => CERT_SYSTEM_STORE_CURRENT_USER,
            Location::LocalMachine => CERT_SYSTEM_STORE_LOCAL_MACHINE,
        },
        readonly,
    )
}

/// Open the `store.kind` registry store at an explicit system-store location
/// (e.g. the Group Policy or Enterprise hive of LocalMachine).
fn open_at(store: SystemStore, location_flag: u32, readonly: bool) -> Result<OpenStore> {
    let name: Vec<u16> = match store.kind {
        StoreKind::Root => "ROOT",
        StoreKind::Ca => "CA",
    }
    .encode_utf16()
    .chain(std::iter::once(0))
    .collect();

    let mut flags = CERT_STORE_OPEN_EXISTING_FLAG.0 | location_flag;
    if readonly {
        flags |= CERT_STORE_READONLY_FLAG.0;
    }

    // SYSTEM_REGISTRY (not SYSTEM): target the location's own physical registry
    // store. The plain SYSTEM provider opens a *collection* view — under
    // CurrentUser it includes the LocalMachine members, so a user-level remove
    // could reach through and delete machine certificates. The registry
    // provider reads and writes exactly one hive.
    let handle = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_REGISTRY_W,
            CERT_QUERY_ENCODING_TYPE(0),
            HCRYPTPROV_LEGACY::default(),
            CERT_OPEN_STORE_FLAGS(flags),
            Some(name.as_ptr() as *const core::ffi::c_void),
        )
    }
    .map_err(|e| Error::Store(format!("CertOpenStore({store:?}): {e}")))?;
    Ok(OpenStore(handle))
}

/// Append every parseable certificate in `handle` to `out`.
fn enumerate(handle: &OpenStore, out: &mut Vec<InstalledCert>) {
    let mut ctx: *const CERT_CONTEXT = std::ptr::null();
    loop {
        // Passing the previous context frees it; the loop ends with null.
        ctx = unsafe { CertEnumCertificatesInStore(handle.0, Some(ctx)) };
        if ctx.is_null() {
            break;
        }
        let der = unsafe {
            std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
        };
        // Some stores contain non-X.509 oddities; skip anything unparseable.
        if let Ok(info) = CertInfo::from_der(der) {
            out.push(InstalledCert {
                subject: info.subject,
                sha1: info.sha1,
                not_after: info.not_after,
            });
        }
    }
}

impl TrustStore for WindowsStore {
    fn list(&self, store: SystemStore) -> Result<Vec<InstalledCert>> {
        let mut out = Vec::new();
        enumerate(&open(store, true)?, &mut out);
        // Machine-wide trust also comes from Group Policy and the Enterprise
        // (AD) store. Count those as present so a GPO-provisioned machine is
        // not told its DoD roots are missing; they are read-only to Fossroot,
        // and removal still only touches the registry store opened above.
        if store.location == Location::LocalMachine {
            for flag in [
                CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY,
                CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE,
            ] {
                if let Ok(h) = open_at(store, flag, true) {
                    let mut extra = Vec::new();
                    enumerate(&h, &mut extra);
                    for c in extra {
                        if !out.iter().any(|o: &InstalledCert| o.sha1 == c.sha1) {
                            out.push(c);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn add(&self, store: SystemStore, der: &[u8]) -> Result<()> {
        let handle = open(store, false)?;
        unsafe {
            CertAddEncodedCertificateToStore(
                handle.0,
                X509_ASN_ENCODING,
                der,
                CERT_STORE_ADD_REPLACE_EXISTING,
                None,
            )
        }
        .map_err(|e| Error::Store(format!("CertAddEncodedCertificateToStore: {e}")))
    }

    fn remove_by_sha1(&self, store: SystemStore, sha1: &[u8; 20]) -> Result<bool> {
        let handle = open(store, false)?;
        let blob = CRYPT_INTEGER_BLOB {
            cbData: sha1.len() as u32,
            pbData: sha1.as_ptr() as *mut u8,
        };
        let found = unsafe {
            CertFindCertificateInStore(
                handle.0,
                X509_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some(&blob as *const CRYPT_INTEGER_BLOB as *const core::ffi::c_void),
                None,
            )
        };
        if found.is_null() {
            return Ok(false);
        }
        // CertDeleteCertificateFromStore always frees the context it is given.
        unsafe { CertDeleteCertificateFromStore(found) }
            .map_err(|e| Error::Store(format!("CertDeleteCertificateFromStore: {e}")))?;
        Ok(true)
    }

    fn probe_write(&self, store: SystemStore) -> Result<()> {
        // Opening HKLM's store "for write" succeeds without admin; only the
        // first add/delete fails. Check the token instead, so the user gets
        // the explanation before any change is planned.
        if store.location == Location::LocalMachine && !is_elevated() {
            return Err(Error::Store(
                "administrator rights are required for the Local Machine store".into(),
            ));
        }
        open(store, false).map(|_| ())
    }
}

/// True when the current process token is elevated (running as Administrator).
/// A process's elevation never changes, so the answer is computed once.
pub fn is_elevated() -> bool {
    static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ELEVATED.get_or_init(query_elevated)
}

fn query_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}
