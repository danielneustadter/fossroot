//! Platform trust-store abstraction.
//!
//! One [`TrustStore`] implementation per OS (Windows CryptoAPI, macOS
//! Security.framework keychains, Linux `ca-certificates`), all driven through
//! the same [`SystemStore`] addressing so the CLI, GUI, and diff logic are
//! platform-agnostic. [`platform_info`] tells callers how the two [`Location`]s
//! actually behave on this OS so they can present them honestly.

use crate::Result;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

/// Which physical store location to operate on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    CurrentUser,
    LocalMachine,
}

/// Which logical store: trusted roots or intermediate CAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// Windows "ROOT" store (trusted root certification authorities).
    Root,
    /// Windows "CA" store (intermediate certification authorities).
    Ca,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemStore {
    pub location: Location,
    pub kind: StoreKind,
}

/// A certificate as found in a platform store.
#[derive(Debug, Clone, serde::Serialize)]
pub struct InstalledCert {
    pub subject: String,
    #[serde(serialize_with = "ser_hex")]
    pub sha1: [u8; 20],
    pub not_after: i64,
}

fn ser_hex<S: serde::Serializer>(b: &[u8; 20], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&crate::certs::hex(b))
}

/// How this platform's trust stores are laid out, for UIs that must present
/// [`Location`] honestly (Linux has no per-user store, for example).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PlatformInfo {
    /// Short OS name for display.
    pub os: &'static str,
    /// True when [`Location::CurrentUser`] is a real, separate store that can be
    /// written without elevation. False when both locations alias one
    /// system-wide store (Linux), in which case every write needs root.
    pub has_user_store: bool,
    /// Human name for the per-user store (meaningful only if `has_user_store`).
    pub user_store_name: &'static str,
    /// Human name for the machine-wide store.
    pub machine_store_name: &'static str,
    /// One-line hint for how to obtain the privilege needed to write the
    /// machine-wide store from a terminal.
    pub elevation_hint: &'static str,
}

/// Describe the trust-store layout of the current platform.
pub fn platform_info() -> PlatformInfo {
    #[cfg(windows)]
    {
        PlatformInfo {
            os: "Windows",
            has_user_store: true,
            user_store_name: "Current User (CryptoAPI)",
            machine_store_name: "Local Machine (CryptoAPI)",
            elevation_hint: "run from an Administrator shell",
        }
    }
    #[cfg(target_os = "macos")]
    {
        PlatformInfo {
            os: "macOS",
            has_user_store: true,
            user_store_name: "Login keychain",
            machine_store_name: "System keychain",
            elevation_hint: "prefix the command with sudo",
        }
    }
    #[cfg(target_os = "linux")]
    {
        PlatformInfo {
            os: "Linux",
            has_user_store: false,
            user_store_name: "System trust store",
            machine_store_name: "System trust store",
            elevation_hint: "prefix the command with sudo",
        }
    }
}

/// True when this process already holds the privilege required to write the
/// machine-wide store (Administrator token on Windows, root on Unix).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        windows::is_elevated()
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
}

/// Read/write access to a platform trust store.
pub trait TrustStore {
    fn list(&self, store: SystemStore) -> Result<Vec<InstalledCert>>;
    fn add(&self, store: SystemStore, der: &[u8]) -> Result<()>;
    /// Returns true if a certificate was found and removed.
    fn remove_by_sha1(&self, store: SystemStore, sha1: &[u8; 20]) -> Result<bool>;
    /// Cheap check that the store can be opened for writing (e.g. detects a
    /// non-elevated process targeting LocalMachine before any work is planned).
    fn probe_write(&self, store: SystemStore) -> Result<()>;
    /// Finish a batch of `add`/`remove_by_sha1` calls. Windows and macOS
    /// stores apply each change immediately, so this is a no-op there; Linux
    /// rebuilds the consolidated system bundle here, once, instead of after
    /// every certificate. Callers must invoke it after their last write. It
    /// also finishes work an earlier run left undone (a Linux rebuild that
    /// failed), so it is safe and useful to call with nothing to add.
    fn commit(&self) -> Result<()> {
        Ok(())
    }
    /// True when [`commit`](Self::commit) has work to do: changes in this
    /// batch, or a rebuild an earlier run never completed. Lets callers that
    /// found nothing to add or remove still repair such a store.
    fn needs_commit(&self) -> bool {
        false
    }
}

/// The trust store implementation for the current platform.
#[cfg(windows)]
pub fn platform() -> impl TrustStore {
    windows::WindowsStore
}

#[cfg(target_os = "linux")]
pub fn platform() -> impl TrustStore {
    linux::LinuxStore::default()
}

#[cfg(target_os = "macos")]
pub fn platform() -> impl TrustStore {
    macos::MacStore
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_info_is_consistent() {
        let info = platform_info();
        assert!(!info.os.is_empty());
        assert!(!info.machine_store_name.is_empty());
        assert!(!info.elevation_hint.is_empty());
        if !info.has_user_store {
            // Both locations alias one store, so they must present the same name.
            assert_eq!(info.user_store_name, info.machine_store_name);
        }
    }

    #[test]
    fn elevation_check_does_not_panic() {
        // Value depends on how the tests are run; only the call itself is
        // under test.
        let _ = is_elevated();
    }
}
