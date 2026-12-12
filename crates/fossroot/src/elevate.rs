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
//!   The GUI runs the equivalent CLI command that way (the same code path a
//!   terminal user would take with `sudo`) and refreshes when it finishes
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

/// The path to launch for a re-invocation of this program as root.
///
/// Inside an AppImage `current_exe` points into a per-user FUSE mount that a
/// root process cannot read, so the AppImage file itself must be launched.
/// `APPIMAGE` is an ordinary environment variable, though: anything running as
/// this user could point it at another program and have the password prompt
/// run that as root. So it is honored only when this process really is
/// running from an AppImage mount (`current_exe` inside `APPDIR`) and the
/// file it names is a regular file owned by this user or root.
#[cfg(unix)]
fn self_path() -> Result<std::path::PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    #[cfg(target_os = "linux")]
    {
        if let (Some(appimage), Some(appdir)) =
            (std::env::var_os("APPIMAGE"), std::env::var_os("APPDIR"))
        {
            use std::os::unix::fs::MetadataExt;
            let appimage = std::path::PathBuf::from(appimage);
            let inside_mount = exe.starts_with(std::path::Path::new(&appdir));
            let meta = std::fs::metadata(&appimage)
                .map_err(|e| format!("APPIMAGE {}: {e}", appimage.display()))?;
            // SAFETY: geteuid has no preconditions and cannot fail.
            let uid = unsafe { libc::geteuid() };
            let owner_ok = meta.uid() == uid || meta.uid() == 0;
            if inside_mount && appimage.is_absolute() && meta.is_file() && owner_ok {
                return Ok(appimage);
            }
            return Err(format!(
                "refusing to elevate: APPIMAGE={} does not look like the running AppImage",
                appimage.display()
            ));
        }
    }
    Ok(exe)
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
    // AppleScript string literal: escape backslash and double quote. stderr
    // is folded into stdout because `do shell script` only returns stdout.
    let script = format!(
        "do shell script \"{} 2>&1\" with administrator privileges",
        shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("cannot run osascript: {e}"))?;
    // osascript reports a dismissed password dialog as error -128.
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("-128") {
        return Err("Cancelled: no changes made.".into());
    }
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
    // pkexec: 126 = authorization dismissed or denied, 127 = not authorized.
    if matches!(out.status.code(), Some(126) | Some(127)) {
        return Err("Cancelled or not authorized: no changes made.".into());
    }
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
        // The CLI prints failures as "error: …"; prefer that line, from
        // whichever stream carried it, over the last line of progress output.
        let all: Vec<&str> = stdout.lines().chain(stderr.lines()).collect();
        let detail = all
            .iter()
            .rev()
            .find(|l| l.trim_start().starts_with("error:"))
            .or_else(|| all.iter().rev().find(|l| !l.trim().is_empty()))
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| "authorization failed".into());
        Err(format!("{detail} (or run from a terminal: {fallback})"))
    }
}

#[cfg(windows)]
pub fn run_elevated_cli(_args: &[String]) -> Result<String, String> {
    Err("use 'Relaunch as admin' on Windows".into())
}

/// Windows: start a second, elevated copy of the GUI via UAC, opened on the
/// same bundle group. Returns an error if the user declined the UAC prompt or
/// the launch failed; on success the caller should close this instance.
#[cfg(windows)]
pub fn relaunch_elevated(group: Group) -> Result<(), String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let exe_w = wide(&exe.to_string_lossy());
    let params_w = wide(&format!("gui --group {}", group.token()));
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute returns a value > 32 on success; 5 (access denied) when
    // the user clicks No at the UAC prompt.
    match rc.0 as isize {
        n if n > 32 => Ok(()),
        5 => Err("Administrator prompt was declined: nothing changed.".into()),
        n => Err(format!(
            "Could not start an elevated copy (ShellExecute error {n})."
        )),
    }
}

#[cfg(not(windows))]
pub fn relaunch_elevated(_group: Group) -> Result<(), String> {
    Err("not supported on this platform".into())
}
