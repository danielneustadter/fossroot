use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand};
use fossroot_core::certs::format_unix;
use fossroot_core::store::{platform, Location, StoreKind, SystemStore, TrustStore};
use fossroot_core::{
    diff, is_elevated, platform_info, Bundle, CertStatus, DiffReport, FetchOptions, Group,
};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

/// `0.1.0 (abc123, x86_64-unknown-linux-gnu)`: hash and target are injected
/// by build.rs; tarball builds without git report "unknown".
const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("FOSSROOT_GIT_HASH"),
    ", ",
    env!("FOSSROOT_TARGET"),
    ")"
);

/// Version of the `status --json` document layout. Bumped on any change that
/// removes or renames a field; adding fields does not bump it.
const JSON_SCHEMA_VERSION: u32 = 2;

#[derive(Parser)]
#[command(
    name = "fossroot",
    version,
    long_version = LONG_VERSION,
    about = "Open-source manager for DoD PKI CA certificate trust stores",
    after_help = "Running with no arguments launches the GUI.\n\
                  Fossroot never ships the certificates it installs: bundles are fetched from\n\
                  DISA's official distribution point (dl.dod.cyber.mil) and must chain to root\n\
                  CAs whose fingerprints are pinned in the source code.\n\n\
                  Exit codes: 0 success; 1 error or aborted; status --check: 1 missing, 2 stale."
)]
struct Args {
    /// DISA bundle group [default: dod; with --offline, read from the file]
    #[arg(
        long,
        global = true,
        value_name = "GROUP",
        value_parser = clap::builder::PossibleValuesParser::new(["dod", "eca", "jitc", "wcf"])
            .map(|s| Group::from_token(&s).expect("validated by PossibleValuesParser")),
        ignore_case = true
    )]
    group: Option<Group>,

    /// HTTPS proxy for the download, e.g. http://proxy.example:8080
    /// [default: the HTTPS_PROXY / ALL_PROXY environment variables]
    #[arg(long, global = true, value_name = "URL")]
    proxy: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show bundle verification and per-store install coverage (read-only)
    Status {
        /// Use a local bundle zip or .p7b instead of downloading
        #[arg(long, value_name = "FILE")]
        offline: Option<PathBuf>,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// List every certificate, not just a summary
        #[arg(long, short)]
        verbose: bool,
        /// Exit 1 if any bundle CA is missing (from both stores), 2 if only
        /// stale DoD CAs remain; for compliance scripts (Intune, Jamf, cron)
        #[arg(long)]
        check: bool,
    },
    /// Install missing bundle certificates into a trust store
    Install {
        /// Target the machine-wide store (needs admin/sudo). Always the case
        /// on Linux, which has no per-user store.
        #[arg(long)]
        machine: bool,
        /// Use a local bundle zip or .p7b instead of downloading
        #[arg(long, value_name = "FILE")]
        offline: Option<PathBuf>,
        /// Also remove DoD PKI CAs that DISA has dropped from the DoD bundle
        /// (DoD group and signed bundle zips only)
        #[arg(long)]
        prune: bool,
        /// Skip the confirmation prompt (required when not run interactively)
        #[arg(long, short)]
        yes: bool,
    },
    /// Remove the current bundle's certificates from a trust store
    ///
    /// Removes every certificate that is in the current DISA bundle,
    /// whoever installed it (Fossroot, InstallRoot, or your IT department).
    /// Nothing outside the bundle is touched.
    Remove {
        /// Target the machine-wide store (needs admin/sudo). Always the case
        /// on Linux, which has no per-user store.
        #[arg(long)]
        machine: bool,
        /// Use a local bundle zip or .p7b instead of downloading
        #[arg(long, value_name = "FILE")]
        offline: Option<PathBuf>,
        /// Skip the confirmation prompt (required when not run interactively)
        #[arg(long, short)]
        yes: bool,
    },
    /// Export bundle certificates as individual .cer files plus a PEM chain
    ///
    /// For trust stores Fossroot does not manage: Firefox, Java keystores,
    /// WSL, containers, other machines.
    Export {
        /// Output directory (created if needed)
        #[arg(long, short, value_name = "DIR", default_value = "fossroot-export")]
        out: PathBuf,
        /// Use a local bundle zip or .p7b instead of downloading
        #[arg(long, value_name = "FILE")]
        offline: Option<PathBuf>,
    },
    /// Verify a bundle zip or .p7b file and print the report (touches no store)
    ///
    /// Lets you check a hand-carried bundle before taking it to an air-gapped
    /// machine.
    Verify {
        /// The unclass-certificates_pkcs7_<GROUP>.zip (or a .p7b) to check
        file: PathBuf,
    },
    /// Print a shell completion script to stdout
    ///
    /// e.g. `fossroot completions bash > /etc/bash_completion.d/fossroot`
    Completions {
        /// bash, zsh, fish, powershell, or elvish
        shell: clap_complete::Shell,
    },
    /// Write roff man pages into a directory (for packagers)
    #[command(hide = true)]
    Man {
        /// Output directory (created if needed)
        #[arg(long, value_name = "DIR", default_value = "man")]
        out: PathBuf,
    },
    /// Open the GUI on a given --group (used by "Relaunch as admin")
    #[command(hide = true)]
    Gui,
}

/// Set when a GUI-subsystem Windows exe attached to a shell that is not
/// waiting for it, so reading the keyboard would race the shell.
static DETACHED_CONSOLE: AtomicBool = AtomicBool::new(false);

// Unused by the fossroot-cli binary, which is never GUI-subsystem.
#[allow(dead_code)]
pub fn set_detached_console() {
    DETACHED_CONSOLE.store(true, Ordering::Relaxed);
}

/// An error that carries a specific exit code (e.g. `status --check`).
#[derive(Debug)]
struct ExitCode(i32);
impl std::fmt::Display for ExitCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "exit {}", self.0)
    }
}
impl std::error::Error for ExitCode {}

/// Run the CLI and return the process exit code. Errors are printed here.
pub fn main_with_exit_code() -> i32 {
    match run() {
        Ok(()) => 0,
        Err(e) => match e.downcast_ref::<ExitCode>() {
            Some(ExitCode(code)) => *code,
            None => {
                eprintln!("error: {e}");
                1
            }
        },
    }
}

fn run() -> CliResult<()> {
    let args = Args::parse();
    let fetch = FetchOptions { proxy: args.proxy };
    let group = args.group;
    match args.command {
        Command::Status {
            offline,
            json,
            verbose,
            check,
        } => status(group, &fetch, offline, json, verbose, check),
        Command::Install {
            machine,
            offline,
            prune,
            yes,
        } => install(group, &fetch, machine, offline, prune, yes),
        Command::Remove {
            machine,
            offline,
            yes,
        } => remove(group, &fetch, machine, offline, yes),
        Command::Export { out, offline } => export(group, &fetch, out, offline),
        Command::Verify { file } => {
            let bundle = load_bundle(group, &fetch, Some(file))?;
            print_verification(&bundle);
            println!("\nOK: bundle verified. No trust store was read or changed.");
            Ok(())
        }
        Command::Completions { shell } => {
            let mut cmd = <Args as clap::CommandFactory>::command();
            clap_complete::generate(shell, &mut cmd, "fossroot", &mut std::io::stdout());
            Ok(())
        }
        Command::Man { out } => write_man_pages(&out),
        Command::Gui => crate::gui::run(group).map_err(|e| e.to_string().into()),
    }
}

/// One page per visible subcommand plus the main page, named the way
/// `mandb` expects (fossroot.1, fossroot-status.1, ...).
fn write_man_pages(out: &Path) -> CliResult<()> {
    use clap::CommandFactory;
    std::fs::create_dir_all(out)?;
    let cmd = Args::command();
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd.clone()).render(&mut buf)?;
    std::fs::write(out.join("fossroot.1"), &buf)?;
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        // clap's builder wants 'static names; leaking a handful of short
        // strings in this one-shot generator command is fine.
        let name: &'static str = Box::leak(format!("fossroot-{}", sub.get_name()).into_boxed_str());
        let mut buf = Vec::new();
        clap_mangen::Man::new(sub.clone().name(name)).render(&mut buf)?;
        std::fs::write(out.join(format!("{name}.1")), &buf)?;
    }
    eprintln!("wrote man pages to {}", out.display());
    Ok(())
}

fn load_bundle(
    group: Option<Group>,
    fetch: &FetchOptions,
    offline: Option<PathBuf>,
) -> CliResult<Bundle> {
    let bundle = match offline {
        Some(path) => {
            eprintln!("Loading bundle from {} ...", path.display());
            Bundle::from_file(&path, group)?
        }
        None => {
            let group = group.unwrap_or(Group::Dod);
            eprintln!("Fetching {} bundle from {} ...", group.name(), group.url());
            Bundle::fetch_group_with(group, fetch).map_err(|e| match e {
                fossroot_core::Error::Network(_) => format!(
                    "{e}\nBehind a proxy? Pass --proxy http://host:port or set HTTPS_PROXY.\n\
                     No access at all? Download {} on another machine and use --offline <file>.",
                    group.url()
                ),
                other => other.to_string(),
            })?
        }
    };
    if let Some(warning) = bundle.group.warning() {
        eprintln!("WARNING: {warning}");
    }
    Ok(bundle)
}

/// Resolve `--machine` to a store location. Platforms without a per-user
/// store (Linux) always target the system-wide store.
fn target_location(machine: bool) -> CliResult<Location> {
    if machine || !platform_info().has_user_store {
        return Ok(Location::LocalMachine);
    }
    // Under sudo on macOS, "the user's login keychain" is root's, not the
    // person's at the keyboard: almost certainly not what was meant.
    if cfg!(target_os = "macos") && is_elevated() {
        return Err(
            "running as root without --machine would change root's login keychain, \
                    not yours. Use --machine for the System keychain, or drop sudo."
                .into(),
        );
    }
    Ok(Location::CurrentUser)
}

fn location_name(location: Location) -> &'static str {
    let info = platform_info();
    match location {
        Location::CurrentUser => info.user_store_name,
        Location::LocalMachine => info.machine_store_name,
    }
}

fn kind_label(kind: StoreKind) -> &'static str {
    match kind {
        StoreKind::Root => "ROOT",
        StoreKind::Ca => "CA",
    }
}

fn diff_location(bundle: &Bundle, location: Location) -> CliResult<DiffReport> {
    let store = platform();
    let in_root = store.list(SystemStore {
        location,
        kind: StoreKind::Root,
    })?;
    let in_ca = store.list(SystemStore {
        location,
        kind: StoreKind::Ca,
    })?;
    Ok(diff::diff(
        bundle.group,
        &bundle.certs,
        &in_root,
        &in_ca,
        chrono::Utc::now().timestamp(),
    ))
}

fn print_verification(bundle: &Bundle) {
    println!(
        "Bundle:    {} v{} ({} certificates)",
        bundle.group.name(),
        bundle.version,
        bundle.certs.len()
    );
    println!("Source:    {}", bundle.source);
    if !bundle.zip_sha256.is_empty() {
        println!("Zip SHA-256: {}", bundle.zip_sha256);
    }
    match &bundle.verify.manifest_signer {
        Some(signer) if bundle.verify.manifest_signed => println!(
            "Manifest:  signature OK, signed by DoD PKI credential '{signer}'; \
             certificate file checksum matches"
        ),
        _ => println!("Manifest:  none (bare .p7b input; chain verification only)"),
    }
    println!(
        "Chains:    all {} certificates verify to pinned {} roots ({})",
        bundle.verify.chained_ok,
        bundle.group.name(),
        bundle.verify.anchored_roots.join(", ")
    );
}

/// Bundle CAs (non-expired) trusted via either store.
fn effective(user: &DiffReport, machine: &DiffReport) -> (usize, usize) {
    let installed = user
        .entries
        .iter()
        .zip(machine.entries.iter())
        .filter(|(u, m)| u.status == CertStatus::Installed || m.status == CertStatus::Installed)
        .count();
    let expired_missing = user
        .entries
        .iter()
        .zip(machine.entries.iter())
        .filter(|(u, m)| u.status == CertStatus::Expired && m.status == CertStatus::Expired)
        .count();
    (installed, user.entries.len() - expired_missing)
}

fn status(
    group: Option<Group>,
    fetch: &FetchOptions,
    offline: Option<PathBuf>,
    json: bool,
    verbose: bool,
    check: bool,
) -> CliResult<()> {
    let bundle = load_bundle(group, fetch, offline)?;
    let user = diff_location(&bundle, Location::CurrentUser)?;
    let machine = diff_location(&bundle, Location::LocalMachine)?;
    let info = platform_info();
    let (eff_installed, eff_total) = if info.has_user_store {
        effective(&user, &machine)
    } else {
        (machine.installed, machine.installed + machine.missing)
    };
    let stale_any = !user.stale.is_empty() || !machine.stale.is_empty();
    let check_code = if eff_installed < eff_total {
        1
    } else if stale_any {
        2
    } else {
        0
    };

    if json {
        let out = serde_json::json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "fossroot_version": env!("CARGO_PKG_VERSION"),
            "platform": info,
            "bundle": {
                "group": bundle.group,
                "version": bundle.version,
                "source": bundle.source,
                "zip_sha256": bundle.zip_sha256,
                "cert_count": bundle.certs.len(),
                "verify": bundle.verify,
            },
            "effective": { "installed": eff_installed, "total": eff_total },
            "current_user": user,
            "local_machine": machine,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return finish_check(check, check_code);
    }

    print_verification(&bundle);
    println!();
    let locations: Vec<(&str, &DiffReport)> = if info.has_user_store {
        vec![
            (info.user_store_name, &user),
            (info.machine_store_name, &machine),
        ]
    } else {
        vec![(info.machine_store_name, &machine)]
    };
    let name_width = locations.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
    let verdict = if eff_installed == eff_total {
        "OK, all set"
    } else {
        "INCOMPLETE"
    };
    println!(
        "Effective trust: {eff_installed}/{eff_total} {} CAs trusted on this machine ({verdict})",
        bundle.group.name()
    );
    for (name, report) in &locations {
        let usable = report.installed + report.missing;
        println!(
            "{name:<name_width$}: {}/{} installed, {} missing{}{}",
            report.installed,
            usable,
            report.missing,
            if report.expired > 0 {
                format!(" ({} expired in bundle, ignored)", report.expired)
            } else {
                String::new()
            },
            if report.stale.is_empty() {
                String::new()
            } else {
                format!(
                    ", {} stale DoD CAs (see --verbose; remove with install --prune)",
                    report.stale.len()
                )
            }
        );
    }

    if verbose {
        println!();
        println!(
            "{:<44} {:<5} {:<10} {:<10}",
            "Certificate",
            "Store",
            "Expires",
            if info.has_user_store {
                "User/Machine"
            } else {
                "Status"
            }
        );
        for (ue, me) in user.entries.iter().zip(machine.entries.iter()) {
            let status = if info.has_user_store {
                format!("{:?}/{:?}", ue.status, me.status)
            } else {
                format!("{:?}", me.status)
            };
            println!(
                "{:<44} {:<5} {:<10} {status}",
                ue.cert.display_name(),
                kind_label(ue.store),
                format_unix(ue.cert.not_after),
            );
        }
        for (loc, report) in &locations {
            for stale in &report.stale {
                println!(
                    "STALE in {loc}: {} (expires {})",
                    stale.subject,
                    format_unix(stale.not_after)
                );
            }
        }
    } else if eff_installed < eff_total {
        // The store a plain `fossroot install` would write to.
        let default_loc = target_location(false).unwrap_or(Location::LocalMachine);
        let default_report = match default_loc {
            Location::CurrentUser => &user,
            Location::LocalMachine => &machine,
        };
        let missing_default: Vec<_> = default_report
            .entries
            .iter()
            .filter(|e| e.status == CertStatus::Missing)
            .collect();
        if !missing_default.is_empty() {
            println!("\nMissing from {}:", location_name(default_loc));
            for e in missing_default {
                println!(
                    "  {} [{}] expires {}",
                    e.cert.display_name(),
                    kind_label(e.store),
                    format_unix(e.cert.not_after)
                );
            }
            println!("\nRun `fossroot install` to add them.");
        }
    }
    if !verbose {
        println!("\n(use --verbose for the full certificate list, --json for machine output)");
    }
    finish_check(check, check_code)
}

fn finish_check(check: bool, code: i32) -> CliResult<()> {
    if check && code != 0 {
        return Err(Box::new(ExitCode(code)));
    }
    Ok(())
}

fn probe_write_or_explain(location: Location) -> CliResult<()> {
    let store = platform();
    let info = platform_info();
    for kind in [StoreKind::Root, StoreKind::Ca] {
        if let Err(e) = store.probe_write(SystemStore { location, kind }) {
            if location == Location::LocalMachine {
                let alternative = if info.has_user_store {
                    format!(
                        ", or drop --machine to install into your {} only (no admin needed)",
                        info.user_store_name
                    )
                } else {
                    String::new()
                };
                return Err(format!(
                    "cannot write to the {} ({e}).\n\
                     To change it, {}{alternative}.",
                    info.machine_store_name, info.elevation_hint
                )
                .into());
            }
            return Err(e.into());
        }
    }
    Ok(())
}

/// Ask before changing anything. Without a real interactive terminal there is
/// no one to ask, so that is an error unless --yes was given.
fn confirm(prompt: &str, yes: bool) -> CliResult<bool> {
    if yes {
        return Ok(true);
    }
    if DETACHED_CONSOLE.load(Ordering::Relaxed) {
        return Err(
            "this is the GUI build of Fossroot, so your terminal is not waiting for it \
                    and cannot answer a prompt. Re-run with --yes, or use fossroot-cli.exe."
                .into(),
        );
    }
    if !std::io::stdin().is_terminal() {
        return Err("confirmation required but stdin is not a terminal; re-run with --yes".into());
    }
    eprint!("{prompt} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// Print per-certificate failures and turn them into the command's error.
fn report_failures(done: &str, failures: &[(String, String)]) -> CliResult<()> {
    if failures.is_empty() {
        return Ok(());
    }
    eprintln!("\n{} certificate(s) failed:", failures.len());
    for (name, err) in failures {
        eprintln!("  {name}: {err}");
    }
    Err(format!(
        "{done}, but {} change(s) failed (see above); re-run to retry",
        failures.len()
    )
    .into())
}

fn install(
    group: Option<Group>,
    fetch: &FetchOptions,
    machine: bool,
    offline: Option<PathBuf>,
    prune: bool,
    yes: bool,
) -> CliResult<()> {
    let location = target_location(machine)?;
    probe_write_or_explain(location)?;
    let bundle = load_bundle(group, fetch, offline)?;
    print_verification(&bundle);
    if prune && (bundle.group != Group::Dod || !bundle.verify.manifest_signed) {
        return Err(
            "--prune works only with the DoD group and a signed bundle zip \
                    (the official download or its .zip); it was not applied"
                .into(),
        );
    }
    let report = diff_location(&bundle, location)?;

    let to_install: Vec<_> = report
        .entries
        .iter()
        .filter(|e| e.status == CertStatus::Missing)
        .collect();
    let stale = if prune {
        report.stale.clone()
    } else {
        Vec::new()
    };

    if to_install.is_empty() && stale.is_empty() {
        let store = platform();
        if store.needs_commit() {
            // Every anchor is in place but an earlier rebuild of the system
            // trust bundle never completed (Linux): finish it now.
            println!(
                "\nAll {} bundle certificates are present, but the last trust-store \
                 rebuild did not complete; rebuilding now.",
                bundle.group.name()
            );
            store.commit()?;
            println!("Done: trust store rebuilt.");
            return Ok(());
        }
        println!(
            "\nNothing to do: the {} is already up to date with {} bundle v{}.",
            location_name(location),
            bundle.group.name(),
            bundle.version
        );
        return Ok(());
    }

    println!("\nPlanned changes for the {}:", location_name(location));
    for e in &to_install {
        println!(
            "  + {} -> {} store (expires {})",
            e.cert.display_name(),
            kind_label(e.store),
            format_unix(e.cert.not_after)
        );
    }
    for s in &stale {
        println!(
            "  - {} (stale: no longer in the DISA DoD bundle)",
            s.subject
        );
    }
    if cfg!(windows)
        && location == Location::CurrentUser
        && to_install.iter().any(|e| e.store == StoreKind::Root)
    {
        println!(
            "\nWindows will ask you to confirm each new root certificate. Click Yes; \
             clicking No skips that root."
        );
    }
    if !confirm("Apply these changes?", yes)? {
        println!("Aborted; no changes made.");
        return Err(Box::new(ExitCode(1)));
    }

    let store = platform();
    let mut added = 0usize;
    let mut failures = Vec::new();
    for e in &to_install {
        match store.add(
            SystemStore {
                location,
                kind: e.store,
            },
            &e.cert.der,
        ) {
            Ok(()) => {
                added += 1;
                println!("installed: {}", e.cert.display_name());
            }
            Err(err) => failures.push((e.cert.display_name(), err.to_string())),
        }
    }
    let mut pruned = 0usize;
    for s in &stale {
        for kind in [StoreKind::Root, StoreKind::Ca] {
            match store.remove_by_sha1(SystemStore { location, kind }, &s.sha1) {
                Ok(true) => {
                    pruned += 1;
                    println!("removed stale: {}", s.subject);
                }
                Ok(false) => {}
                Err(err) => failures.push((s.subject.clone(), err.to_string())),
            }
        }
    }
    store.commit()?;
    let done = format!("{added} installed, {pruned} removed");
    report_failures(&done, &failures)?;
    println!("\nDone: {done}.");
    Ok(())
}

fn remove(
    group: Option<Group>,
    fetch: &FetchOptions,
    machine: bool,
    offline: Option<PathBuf>,
    yes: bool,
) -> CliResult<()> {
    let location = target_location(machine)?;
    probe_write_or_explain(location)?;
    let bundle = load_bundle(group, fetch, offline)?;
    let report = diff_location(&bundle, location)?;
    let installed: Vec<_> = report
        .entries
        .iter()
        .filter(|e| e.status == CertStatus::Installed)
        .collect();
    if installed.is_empty() {
        let store = platform();
        if store.needs_commit() {
            // A previous removal deleted the anchors but its rebuild failed,
            // so the system bundle may still trust them (Linux): finish it.
            println!("The last trust-store rebuild did not complete; rebuilding now.");
            store.commit()?;
        }
        println!(
            "No {} bundle certificates are present in the {}; nothing to remove.",
            bundle.group.name(),
            location_name(location)
        );
        return Ok(());
    }
    println!(
        "This removes {} {} certificates from the {}\n\
         (every cert in the current bundle, whoever installed it):",
        installed.len(),
        bundle.group.name(),
        location_name(location)
    );
    for e in &installed {
        println!("  - {}", e.cert.display_name());
    }
    println!(
        "CAC-enabled sites will stop working in apps that use this store until you reinstall."
    );
    if !confirm("Remove them?", yes)? {
        println!("Aborted; no changes made.");
        return Err(Box::new(ExitCode(1)));
    }
    let store = platform();
    let mut removed = 0usize;
    let mut failures = Vec::new();
    for e in &installed {
        match store.remove_by_sha1(
            SystemStore {
                location,
                kind: e.store,
            },
            &e.cert.sha1,
        ) {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(err) => failures.push((e.cert.display_name(), err.to_string())),
        }
    }
    store.commit()?;
    let done = format!("{removed} removed");
    report_failures(&done, &failures)?;
    println!("Done: {done}.");
    Ok(())
}

/// A filesystem-safe file stem from a certificate name.
fn safe_stem(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn export(
    group: Option<Group>,
    fetch: &FetchOptions,
    out: PathBuf,
    offline: Option<PathBuf>,
) -> CliResult<()> {
    let bundle = load_bundle(group, fetch, offline)?;
    print_verification(&bundle);
    std::fs::create_dir_all(&out)?;
    let mut chain = String::new();
    let mut used = std::collections::HashSet::new();
    for cert in &bundle.certs {
        let mut stem = safe_stem(&cert.display_name());
        // Two certs can share a CN (re-keyed CAs): disambiguate by thumbprint
        // instead of silently overwriting one with the other.
        if !used.insert(stem.to_lowercase()) {
            stem = format!("{stem}_{}", &fossroot_core::certs::hex(&cert.sha1)[..8]);
            used.insert(stem.to_lowercase());
        }
        std::fs::write(out.join(format!("{stem}.cer")), &cert.der)?;
        chain.push_str(&fossroot_core::certs::to_pem(&cert.der));
    }
    let chain_name = format!("{}_ca_chain.pem", bundle.group.token());
    std::fs::write(out.join(&chain_name), chain)?;
    println!(
        "\nExported {} certificates and {chain_name} to {}",
        bundle.certs.len(),
        out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        <Args as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn safe_stem_strips_path_characters() {
        assert_eq!(safe_stem("DOD ID CA-59"), "DOD_ID_CA-59");
        assert_eq!(safe_stem("../evil"), ".._evil");
    }
}
