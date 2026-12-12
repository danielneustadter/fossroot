//! `fossroot-cli`: the Fossroot command line as a console-subsystem program.
//!
//! On Windows the main `fossroot.exe` is a GUI-subsystem program so that
//! double-clicking it does not flash a console window. The flip side is that
//! cmd.exe and PowerShell do not wait for it, so exit codes and `[y/N]`
//! prompts are unreliable from a terminal. This binary is the same code with
//! the console subsystem: use it in terminals, scripts, Intune, and SCCM.
//!
//! Built only with `--features cli-bin` (release.yml enables it on Windows);
//! on macOS and Linux the main binary already behaves this way.

#[path = "../cli.rs"]
mod cli;
#[path = "../elevate.rs"]
mod elevate;
#[path = "../gui.rs"]
mod gui;

fn main() {
    std::process::exit(cli::main_with_exit_code());
}
