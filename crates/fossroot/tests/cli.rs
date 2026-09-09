//! Black-box checks of the built `fossroot` binary that need no network and
//! touch no trust store: version/help output, completions, man pages, and
//! offline handling of bad input. These run on every CI platform.

use std::process::Command;

fn fossroot() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fossroot"))
}

#[test]
fn version_reports_crate_version() {
    let out = fossroot().arg("--version").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "unexpected --version output: {stdout}"
    );
    // Long version carries the target triple injected by build.rs.
    assert!(
        stdout.contains('('),
        "long version should include build info"
    );
}

#[test]
fn help_lists_every_user_facing_subcommand() {
    let out = fossroot().arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for sub in ["status", "install", "remove", "export", "completions"] {
        assert!(stdout.contains(sub), "--help is missing '{sub}':\n{stdout}");
    }
    // Packager-only command stays hidden from users.
    assert!(
        !stdout.contains("man "),
        "hidden 'man' subcommand leaked into --help"
    );
}

#[test]
fn completions_render_for_every_shell() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = fossroot().args(["completions", shell]).output().unwrap();
        assert!(out.status.success(), "completions {shell} failed");
        assert!(
            out.stdout.len() > 200,
            "completions {shell} suspiciously short"
        );
    }
}

#[test]
fn man_pages_are_written_for_each_subcommand() {
    let dir = std::env::temp_dir().join(format!("fossroot-man-{}", std::process::id()));
    let out = fossroot()
        .args(["man", "--out"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    for page in [
        "fossroot.1",
        "fossroot-status.1",
        "fossroot-install.1",
        "fossroot-remove.1",
        "fossroot-export.1",
        "fossroot-completions.1",
    ] {
        assert!(dir.join(page).is_file(), "missing man page {page}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_group_is_rejected_before_any_network_access() {
    let out = fossroot()
        .args(["--group", "nope", "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown group"), "stderr: {stderr}");
}

#[test]
fn offline_garbage_bundle_fails_closed() {
    let file = std::env::temp_dir().join(format!("fossroot-bad-{}.p7b", std::process::id()));
    std::fs::write(&file, b"this is not a certificate bundle").unwrap();
    let out = fossroot()
        .args(["status", "--offline"])
        .arg(&file)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(!out.status.success(), "garbage input must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr: {stderr}");
}
