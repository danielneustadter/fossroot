//! fossroot: open-source manager for DoD PKI CA certificate trust stores.
//!
//! One binary, two faces: `fossroot <subcommand>` is a CLI; double-clicking
//! (no arguments) opens the GUI. Release builds use the Windows GUI subsystem
//! so no console window flashes; CLI mode re-attaches to the parent console.
//!
//! Because a GUI-subsystem program is not waited on by cmd.exe or PowerShell,
//! Windows releases also ship `fossroot-cli.exe` (src/bin/fossroot-cli.rs), a
//! console-subsystem build of the same CLI for terminals and scripts.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod cli;
mod elevate;
mod gui;

fn main() {
    if std::env::args().len() <= 1 {
        if let Err(err) = gui::run(None) {
            // No console in GUI mode; surface fatal launch errors via stderr
            // anyway (visible when started from a terminal).
            attach_parent_console();
            eprintln!("error: {err}");
            std::process::exit(1);
        }
        return;
    }
    if attach_parent_console() {
        // An interactive shell started this GUI-subsystem exe and did not
        // wait for it: prompts would fight the shell for keystrokes.
        cli::set_detached_console();
    }
    std::process::exit(cli::main_with_exit_code());
}

/// In release builds the exe uses the GUI subsystem, so CLI invocations must
/// attach back to the console that started them for stdout/stderr to appear.
/// Returns true when output was not redirected, i.e. an interactive shell
/// launched us and is not waiting (a redirected caller, such as a pipe or
/// `Start-Process -Wait`, does wait).
#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() -> bool {
    use windows::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    let redirected = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
        .map(|h| !h.0.is_null() && !h.is_invalid())
        .unwrap_or(false);
    let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS).is_ok() };
    attached && !redirected
}

#[cfg(not(all(windows, not(debug_assertions))))]
fn attach_parent_console() -> bool {
    false
}
