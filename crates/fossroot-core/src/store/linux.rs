//! Linux trust-store backend.
//!
//! Linux has no per-user OS trust store that applications uniformly respect, and
//! no separate "root" vs "intermediate" system stores — there is a single set of
//! system trust anchors, updated by a distro tool. Fossroot therefore:
//!
//! - writes each managed certificate as its own PEM file, named by SHA-1
//!   thumbprint, into the distro's "local anchors" source directory;
//! - runs the distro's update command once per batch ([`TrustStore::commit`])
//!   so the change takes effect — that command takes a second or more, and a
//!   full bundle is ~45 certificates;
//! - classifies a listed anchor as belonging to the ROOT or CA logical store by
//!   whether it is self-issued, so the shared [`crate::diff`] logic still works.
//!
//! Both [`Location`] values map to the same system anchors (writes require root);
//! the location is accepted for API symmetry but does not change the target.
//!
//! "Installed" means the anchor file exists, but trust only takes effect once
//! the rebuild has run. If that rebuild fails (or the process is killed first),
//! the next run would otherwise see every anchor present and never rebuild.
//! Two checks make the rebuild retry: a marker file
//! ([`REBUILD_MARKER`]) written before anchors change and deleted only after a
//! successful rebuild, and, for anchors left by a version without the marker,
//! a fossroot anchor newer than the consolidated bundle the rebuild produces.
//! [`TrustStore::needs_commit`] reports either, and `commit` then rebuilds.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use crate::certs::{hex, to_pem, CertInfo};
use crate::store::{InstalledCert, StoreKind, SystemStore, TrustStore};
use crate::{Error, Result};

/// Present while anchors have changed without a successful rebuild. Contains
/// `fresh` when an anchor was removed (the retry then needs a full rebuild).
/// Kept outside the anchor directory: p11-kit distros parse every file there.
const REBUILD_MARKER: &str = "/var/lib/fossroot/rebuild-pending";

/// Tracks whether anchors changed since the last `update-ca-*` run, so a
/// batch of adds/removes costs one rebuild. If a caller forgets `commit`, the
/// rebuild still happens on drop (best effort — errors are not reportable).
#[derive(Default)]
pub struct LinuxStore {
    dirty: std::cell::Cell<bool>,
    /// At least one anchor was deleted since the last rebuild (needs `--fresh`).
    removed: std::cell::Cell<bool>,
}

impl Drop for LinuxStore {
    fn drop(&mut self) {
        if self.dirty.get() {
            let _ = self.commit();
        }
    }
}

/// A distro's trust-anchor layout: where Fossroot drops PEM files, and the
/// command that rebuilds the consolidated trust store afterwards.
struct Layout {
    anchor_dir: PathBuf,
    update_cmd: &'static str,
    update_args: &'static [&'static str],
    /// Arguments for a full rebuild after anchors were *removed*. Debian's
    /// `update-ca-certificates` only prunes orphaned `/etc/ssl/certs`
    /// symlinks and re-runs `openssl rehash` when its own add/remove counters
    /// are non-zero, which a deleted local anchor never triggers — `--fresh`
    /// clears and rebuilds everything. `update-ca-trust extract` always does.
    fresh_args: &'static [&'static str],
    /// The consolidated PEM bundle the update command regenerates on every
    /// run. An anchor newer than this file has not been rebuilt in yet.
    bundle: &'static str,
}

fn detect_layout() -> Result<Layout> {
    // RHEL / Fedora / SUSE family.
    let rhel = Path::new("/etc/pki/ca-trust/source/anchors");
    if rhel.is_dir() {
        return Ok(Layout {
            anchor_dir: rhel.to_path_buf(),
            update_cmd: "update-ca-trust",
            update_args: &["extract"],
            fresh_args: &["extract"],
            bundle: "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        });
    }
    // openSUSE / SLE: p11-kit anchors, rebuilt by SUSE's update-ca-certificates.
    let suse = Path::new("/etc/pki/trust/anchors");
    if suse.is_dir() {
        return Ok(Layout {
            anchor_dir: suse.to_path_buf(),
            update_cmd: "update-ca-certificates",
            update_args: &[],
            fresh_args: &["--fresh"],
            bundle: "/var/lib/ca-certificates/ca-bundle.pem",
        });
    }
    // Arch / Manjaro: p11-kit trust-source anchors, rebuilt by update-ca-trust.
    let arch = Path::new("/etc/ca-certificates/trust-source/anchors");
    if arch.is_dir() {
        return Ok(Layout {
            anchor_dir: arch.to_path_buf(),
            update_cmd: "update-ca-trust",
            update_args: &["extract"],
            fresh_args: &["extract"],
            bundle: "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
        });
    }
    // Debian / Ubuntu family. Checked last: /etc/ssl/certs exists on nearly
    // every distro, so it only means "Debian" once the others are ruled out,
    // and only if Debian's tool is actually installed.
    let debian = Path::new("/usr/local/share/ca-certificates");
    if debian.is_dir()
        || (Path::new("/etc/ssl/certs").is_dir()
            && Path::new("/usr/sbin/update-ca-certificates").exists())
    {
        return Ok(Layout {
            anchor_dir: debian.to_path_buf(),
            update_cmd: "update-ca-certificates",
            update_args: &[],
            fresh_args: &["--fresh"],
            bundle: "/etc/ssl/certs/ca-certificates.crt",
        });
    }
    Err(Error::Store(
        "unsupported Linux trust layout: none of /etc/pki/ca-trust/source/anchors, \
         /etc/pki/trust/anchors, /etc/ca-certificates/trust-source/anchors, or \
         /usr/local/share/ca-certificates was found. Use `fossroot export` and your \
         distro's own trust tool instead."
            .into(),
    ))
}

/// Files Fossroot manages are named so we can find and remove exactly ours.
fn anchor_filename(sha1: &[u8; 20]) -> String {
    format!("fossroot-{}.crt", hex(sha1))
}

fn is_fossroot_anchor(name: &str) -> bool {
    name.starts_with("fossroot-") && name.ends_with(".crt")
}

/// Record that anchors are about to change, before changing them, so a
/// failed or interrupted rebuild is retried by the next run. Best effort: the
/// anchor-vs-bundle mtime check in [`rebuild_pending`] still catches adds.
fn mark_rebuild_pending(fresh: bool) {
    let marker = Path::new(REBUILD_MARKER);
    if !fresh && marker.exists() {
        return; // never downgrade a pending `fresh` rebuild
    }
    if let Some(dir) = marker.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(marker, if fresh { "fresh\n" } else { "update\n" });
}

/// Whether an earlier run left anchors that were never rebuilt into the
/// system bundle: `Some(fresh)` if so, `None` if the bundle is current.
fn rebuild_pending(layout: &Layout) -> Option<bool> {
    if let Ok(contents) = std::fs::read_to_string(REBUILD_MARKER) {
        return Some(contents.trim() == "fresh");
    }
    // No marker (e.g. anchors written by Fossroot 0.4.0 or earlier): compare
    // our newest anchor with the consolidated bundle. A missing bundle is left
    // alone rather than triggering a rebuild on every run.
    let bundle_mtime = std::fs::metadata(layout.bundle)
        .and_then(|m| m.modified())
        .ok()?;
    newest_anchor_mtime(&layout.anchor_dir)
        .filter(|newest| *newest > bundle_mtime)
        .map(|_| false)
}

fn newest_anchor_mtime(anchor_dir: &Path) -> Option<SystemTime> {
    std::fs::read_dir(anchor_dir)
        .ok()?
        .flatten()
        .filter(|e| is_fossroot_anchor(&e.file_name().to_string_lossy()))
        .filter_map(|e| e.metadata().and_then(|m| m.modified()).ok())
        .max()
}

fn run_update(layout: &Layout, fresh: bool) -> Result<()> {
    let args = if fresh {
        layout.fresh_args
    } else {
        layout.update_args
    };
    let out = Command::new(layout.update_cmd)
        .args(args)
        .output()
        .map_err(|e| Error::Store(format!("failed to run {}: {e}", layout.update_cmd)))?;
    if !out.status.success() {
        return Err(Error::Store(format!(
            "{} failed: {}",
            layout.update_cmd,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

impl TrustStore for LinuxStore {
    fn list(&self, store: SystemStore) -> Result<Vec<InstalledCert>> {
        let layout = detect_layout()?;
        let mut out = Vec::new();
        let dir = match std::fs::read_dir(&layout.anchor_dir) {
            Ok(d) => d,
            Err(_) => return Ok(out), // dir may not exist yet — nothing managed
        };
        for entry in dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_fossroot_anchor(&name) {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            let der = pem_to_der(&bytes).unwrap_or(bytes);
            if let Ok(info) = CertInfo::from_der(&der) {
                // Map ROOT ↔ self-issued, CA ↔ issued-by-another, so the diff
                // logic sees each cert in exactly the store it expects.
                let matches = match store.kind {
                    StoreKind::Root => info.is_self_issued,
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

    fn add(&self, _store: SystemStore, der: &[u8]) -> Result<()> {
        let layout = detect_layout()?;
        let info = CertInfo::from_der(der)?;
        std::fs::create_dir_all(&layout.anchor_dir)
            .map_err(|e| Error::Store(format!("creating {}: {e}", layout.anchor_dir.display())))?;
        let path = layout.anchor_dir.join(anchor_filename(&info.sha1));
        mark_rebuild_pending(false);
        std::fs::write(&path, to_pem(der))
            .map_err(|e| Error::Store(format!("writing {}: {e}", path.display())))?;
        self.dirty.set(true);
        Ok(())
    }

    fn remove_by_sha1(&self, _store: SystemStore, sha1: &[u8; 20]) -> Result<bool> {
        let layout = detect_layout()?;
        let path = layout.anchor_dir.join(anchor_filename(sha1));
        if !path.exists() {
            return Ok(false);
        }
        mark_rebuild_pending(true);
        std::fs::remove_file(&path)
            .map_err(|e| Error::Store(format!("removing {}: {e}", path.display())))?;
        self.dirty.set(true);
        self.removed.set(true);
        Ok(true)
    }

    fn needs_commit(&self) -> bool {
        self.dirty.get() || detect_layout().is_ok_and(|l| rebuild_pending(&l).is_some())
    }

    fn commit(&self) -> Result<()> {
        let layout = detect_layout()?;
        let pending = rebuild_pending(&layout);
        if !self.dirty.get() && pending.is_none() {
            return Ok(());
        }
        let fresh = self.removed.get() || pending == Some(true);
        run_update(&layout, fresh)?;
        match std::fs::remove_file(REBUILD_MARKER) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Store(format!("removing {REBUILD_MARKER}: {e}"))),
        }
        self.dirty.set(false);
        self.removed.set(false);
        Ok(())
    }

    fn probe_write(&self, _store: SystemStore) -> Result<()> {
        let layout = detect_layout()?;
        std::fs::create_dir_all(&layout.anchor_dir).ok();
        let probe = layout.anchor_dir.join(".fossroot-write-probe");
        match std::fs::write(&probe, b"") {
            Ok(()) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) => Err(Error::Store(format!(
                "cannot write to {} ({e}). The Linux trust store is system-wide; \
                 re-run with sudo.",
                layout.anchor_dir.display()
            ))),
        }
    }
}

fn pem_to_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.contains("-----BEGIN") {
        return None;
    }
    let b64: String = text
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()
}
