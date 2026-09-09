//! Obtaining administrator privilege from the GUI.
//!
//! Writing the machine-wide trust store needs elevation on every platform, but
//! each OS hands it out differently:
//!
//! - **Windows** cannot elevate a running process, so the GUI relaunches
//!   itself through the UAC `runas` verb and the elevated instance does the
//!   work ([`relaunch_elevated`]).
//! - **macOS** and **Linux** can run *one command* as root with a native
//!   password prompt (`osascript … with administrator privileges`, `pkexec`).
//!   The GUI runs the equivalent CLI command that way — the same code path a
//!   terminal user would take with `sudo` — and refreshes when it finishes
//!   ([`run_elevated_cli`]). The GUI itself never runs as root.

use fossroot_core::Group;

/// Build the CLI argument list for a privileged action so the GUI and the
/// terminal go through exactly the same verified path.
pub fn cli_args(group: Group, subcommand: &str) -> Vec<String> {
    vec![
        "--group".into(),
        group.token().into(),
        subcommand.into(),
        "--machine".into(),
        "--yes".into(),
    ]
}

/// Whether [`run_elevated_cli`] is available on this platform.
pub const fn can_run_elevated_cli() -> bool {
    cfg!(unix)
}

/// The path to launch for a re-invocation of this program.
///
/// Inside an AppImage `current_exe` points into a per-user FUSE mount that a
/// root process cannot read, so prefer the `APPIMAGE` path the runtime exports.
#[cfg(unix)]
fn self_path() -> Result<std::path::PathBuf, String> {
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        return Ok(appimage.into());
    }
    std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))
}

/// Run `fossroot <args>` as root via the platform's graphical authorization
/// prompt, returning the command's output (last lines) on success.
#[cfg(target_os = "macos")]
pub fn run_elevated_cli(args: &[String]) -> Result<String, String> {
    let exe = self_path()?;
    // Shell command, single-quoted per argument.
    let shell_cmd = std::iter::once(exe.to_string_lossy().into_owned())
        .chain(args.iter().cloned())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    // AppleScript string literal: escape backslash and double quote.
    let script = format!(
        "do shell script \"{} 2>&1\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("cannot run osascript: {e}"))?;
    finish(out, "sudo fossroot install --machine")
}

#[cfg(target_os = "linux")]
pub fn run_elevated_cli(args: &[String]) -> Result<String, String> {
    let exe = self_path()?;
    let out = std::process::Command::new("pkexec")
        .arg(&exe)
        .args(args)
        .output()
        .map_err(|e| {
            format!("cannot run pkexec ({e}). Install polkit, or run from a terminal: sudo fossroot install")
        })?;
    finish(out, "sudo fossroot install")
}

#[cfg(unix)]
fn finish(out: std::process::Output, fallback: &str) -> Result<String, String> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        // The CLI's closing "Done: …" / "Nothing to do …" line is the summary.
        Ok(stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("Done")
            .trim()
            .to_string())
    } else {
        let detail = stdout
            .lines()
            .rev()
            .chain(stderr.lines().rev())
            .find(|l| !l.trim().is_empty())
            .unwrap_or("authorization failed")
            .trim()
            .to_string();
        if detail.contains("canceled")
            || detail.contains("cancelled")
            || detail.contains("dismissed")
        {
            Err("Cancelled — no changes made.".into())
        } else {
            Err(format!("{detail} (or run from a terminal: {fallback})"))
        }
    }
}

#[cfg(windows)]
pub fn run_elevated_cli(_args: &[String]) -> Result<String, String> {
    Err("use 'Relaunch as admin' on Windows".into())
}

/// Windows: start a second, elevated copy of the GUI via UAC. The current
/// instance stays open; the user continues in the elevated one.
#[cfg(windows)]
pub fn relaunch_elevated() {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    if let Ok(exe) = std::env::current_exe() {
        let exe_w: Vec<u16> = exe
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            ShellExecuteW(
                None,
                w!("runas"),
                PCWSTR(exe_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
    }
}

#[cfg(not(windows))]
pub fn relaunch_elevated() {}
