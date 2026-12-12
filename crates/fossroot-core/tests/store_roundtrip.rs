//! CurrentUser intermediate-CA store add/remove roundtrip.
//!
//! Mutates the current user's CA (intermediate) store — never ROOT, so no
//! Windows security prompt or macOS trust-settings change is involved — and
//! cleans up after itself.
//! Gated behind FOSSROOT_STORE_TEST=1 so plain `cargo test` stays
//! side-effect free. If the certificate was already installed (a machine that
//! really uses the DoD PKI), it is put back afterwards.

#![cfg(any(windows, target_os = "macos"))]

use fossroot_core::store::{platform, Location, StoreKind, SystemStore, TrustStore};
use fossroot_core::Bundle;

#[test]
fn current_user_ca_roundtrip() {
    if std::env::var_os("FOSSROOT_STORE_TEST").is_none() {
        eprintln!("skipped: set FOSSROOT_STORE_TEST=1 to run");
        return;
    }
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/unclass-certificates_pkcs7_DoD.zip");
    let raw = std::fs::read(fixture).expect("fixture readable");
    let bundle = Bundle::from_zip_bytes(&raw, "fixture").expect("bundle verifies");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cert = bundle
        .certs
        .iter()
        .find(|c| !c.is_self_issued && !c.is_expired(now))
        .expect("bundle has a live intermediate");

    let store = platform();
    let target = SystemStore {
        location: Location::CurrentUser,
        kind: StoreKind::Ca,
    };

    let present =
        |s: &dyn Fn() -> Vec<fossroot_core::InstalledCert>| s().iter().any(|i| i.sha1 == cert.sha1);
    let listing = || store.list(target).expect("list CA store");

    // Remember whether the user already trusted this CA, so the test never
    // leaves a real machine with less than it started with.
    let was_installed = present(&listing);
    struct Restore<'a, S: TrustStore>(&'a S, SystemStore, &'a [u8], bool);
    impl<S: TrustStore> Drop for Restore<'_, S> {
        fn drop(&mut self) {
            if self.3 {
                let _ = self.0.add(self.1, self.2);
            }
        }
    }
    let _restore = Restore(&store, target, &cert.der, was_installed);

    let _ = store.remove_by_sha1(target, &cert.sha1);
    assert!(!present(&listing), "precondition: cert absent");

    store.add(target, &cert.der).expect("add to CurrentUser CA");
    assert!(present(&listing), "cert present after add");

    assert!(store.remove_by_sha1(target, &cert.sha1).expect("remove"));
    assert!(!present(&listing), "cert gone after remove");
    assert!(
        !store
            .remove_by_sha1(target, &cert.sha1)
            .expect("second remove"),
        "second remove reports not found"
    );
}
