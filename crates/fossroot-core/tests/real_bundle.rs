//! Integration tests against the official DISA bundles vendored in
//! `tests/fixtures/` (see the README there for provenance). They run on every
//! platform with no network access.

use std::path::PathBuf;

use fossroot_core::verify::{anchor_certs, verify_chains_pinned};
use fossroot_core::{Bundle, Group};

fn fixture_path(group: Group) -> PathBuf {
    let slug = match group {
        Group::Dod => "DoD",
        Group::Eca => "ECA",
        Group::Jitc => "JITC",
        Group::Wcf => "WCF",
    };
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("unclass-certificates_pkcs7_{slug}.zip"))
}

fn fixture(group: Group) -> Vec<u8> {
    std::fs::read(fixture_path(group)).expect("fixture readable")
}

#[test]
fn embedded_anchors_match_pins() {
    // anchor_certs() asserts each embedded root matches a pinned fingerprint;
    // this test makes that build-integrity check part of the suite.
    let anchors = anchor_certs();
    assert_eq!(anchors.len(), 4, "expected 4 DoD root anchors");
    assert!(anchors.iter().all(|c| c.is_self_issued));
}

#[test]
fn every_group_verifies_against_its_own_pins() {
    for (group, min) in [
        (Group::Dod, 40),
        (Group::Eca, 5),
        (Group::Jitc, 20),
        (Group::Wcf, 3),
    ] {
        let bundle = Bundle::from_file(&fixture_path(group), Some(group))
            .unwrap_or_else(|e| panic!("{group:?} bundle should verify: {e}"));
        assert_eq!(bundle.group, group);
        assert!(
            bundle.certs.len() >= min,
            "{group:?}: only {} certs",
            bundle.certs.len()
        );
        assert!(
            bundle.verify.manifest_signed,
            "{group:?}: manifest must verify"
        );
        assert!(bundle.verify.roots_pinned);
        assert!(!bundle.version.is_empty() && bundle.version != "unknown");
        // Roots go to ROOT, intermediates to CA: both must exist.
        assert!(bundle.certs.iter().any(|c| c.is_self_issued));
        assert!(bundle.certs.iter().any(|c| !c.is_self_issued));
    }
}

#[test]
fn dod_bundle_anchors_to_dod_roots() {
    let bundle = Bundle::from_zip_bytes(&fixture(Group::Dod), "fixture").unwrap();
    assert_eq!(bundle.group, Group::Dod);
    for root in ["DoD Root CA 3", "DoD Root CA 6"] {
        assert!(
            bundle.verify.anchored_roots.iter().any(|r| r == root),
            "{root} should anchor the bundle: {:?}",
            bundle.verify.anchored_roots
        );
    }
}

#[test]
fn every_issuer_in_real_bundles_is_a_ca() {
    for group in Group::ALL {
        let bundle = Bundle::from_zip_bytes(&fixture(group), "fixture").unwrap();
        for c in &bundle.certs {
            assert!(
                c.is_ca && c.can_sign_certs,
                "{group:?}: {} lacks CA basicConstraints/keyCertSign",
                c.display_name()
            );
        }
    }
}

#[test]
fn group_mismatch_is_refused() {
    let err = Bundle::from_file(&fixture_path(Group::Dod), Some(Group::Eca)).unwrap_err();
    assert!(err.to_string().contains("--group eca"), "{err}");
    let err = Bundle::from_zip_bytes_group(&fixture(Group::Eca), "x", Group::Dod).unwrap_err();
    assert!(err.to_string().contains("not a DoD PKI bundle"), "{err}");
}

#[test]
fn a_root_from_another_group_cannot_ride_along() {
    // A forged DoD bundle that slips in another PKI's root (here: ECA's real,
    // validly self-signed roots) must fail even though every chain is
    // internally consistent. This is what pinning every group buys.
    let mut certs = Bundle::from_zip_bytes(&fixture(Group::Dod), "x")
        .unwrap()
        .certs;
    let eca = Bundle::from_zip_bytes(&fixture(Group::Eca), "x")
        .unwrap()
        .certs;
    certs.extend(eca);
    let err = verify_chains_pinned(&certs, Group::Dod).unwrap_err();
    assert!(err.to_string().contains("pinned root"), "{err}");
}

#[test]
fn roots_only_p7b_is_rejected() {
    // The per-root .p7b files in the zip hold a root and its own subtree; an
    // empty or roots-only input must never verify (it would make every
    // installed CA look stale).
    use std::io::{Cursor, Read};
    let raw = fixture(Group::Dod);
    let mut zip = zip::ZipArchive::new(Cursor::new(raw.as_slice())).unwrap();
    let name = (0..zip.len())
        .map(|i| zip.by_index(i).unwrap().name().unwrap().to_string())
        .find(|n| n.ends_with("DoD_Root_CA_4.der.p7b"))
        .expect("per-root file present");
    let mut p7b = Vec::new();
    zip.by_name(&name).unwrap().read_to_end(&mut p7b).unwrap();
    let err = Bundle::from_p7b_bytes(&p7b, "root4.p7b").unwrap_err();
    assert!(
        err.to_string().contains("root and one intermediate"),
        "{err}"
    );
}

/// Rebuild the official zip with one entry's bytes altered.
fn rezip_with_tamper(raw: &[u8], target_suffix: &str) -> Vec<u8> {
    use std::io::{Cursor, Read, Write};
    let mut src = zip::ZipArchive::new(Cursor::new(raw)).unwrap();
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..src.len() {
        let mut entry = src.by_index(i).unwrap();
        let name = entry.name().unwrap().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name.ends_with(target_suffix) {
            let mid = data.len() / 2;
            data[mid] ^= 0xFF;
        }
        out.start_file::<_, ()>(name, zip::write::FileOptions::default())
            .unwrap();
        out.write_all(&data).unwrap();
    }
    out.finish().unwrap().into_inner()
}

#[test]
fn rejects_tampered_certificates() {
    // Corrupting the certificate payload must trip the signed-manifest checksum
    // (or DER parsing); either way, fail closed.
    for group in Group::ALL {
        // DISA names the file "..._DoD.der.p7b" or "..._eca_der.p7b".
        let tampered = rezip_with_tamper(&fixture(group), "der.p7b");
        assert!(
            Bundle::from_zip_bytes(&tampered, "tampered-p7b").is_err(),
            "{group:?}: tampered certificate payload must be rejected"
        );
    }
}

#[test]
fn rejects_tampered_manifest() {
    for group in Group::ALL {
        let tampered = rezip_with_tamper(&fixture(group), ".sha256");
        assert!(
            Bundle::from_zip_bytes(&tampered, "tampered-manifest").is_err(),
            "{group:?}: tampered manifest must be rejected"
        );
    }
}
