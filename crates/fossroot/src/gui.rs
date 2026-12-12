//! Fossroot GUI (egui/eframe). Same core as the CLI: verify first, show a full
//! diff, change nothing without an explicit click.
//!
//! The layout adapts to the platform's trust-store model reported by
//! [`fossroot_core::platform_info`]: Windows and macOS get a per-user card and
//! a machine-wide card; Linux, which has a single system-wide store, gets one.
//!
//! Install and Remove act on the bundle that is on screen (already downloaded
//! and verified); they never download a second copy that could differ from
//! what the user reviewed. Only the macOS/Linux administrator path re-fetches,
//! because it runs the CLI as a separate root process.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use fossroot_core::store::{platform, Location, StoreKind, SystemStore, TrustStore};
use fossroot_core::{diff, is_elevated, platform_info, Bundle, CertStatus, DiffReport, Group};

use crate::elevate;

const GREEN: Color32 = Color32::from_rgb(0x2e, 0x9e, 0x5b);
const AMBER: Color32 = Color32::from_rgb(0xd9, 0x77, 0x06);
const RED: Color32 = Color32::from_rgb(0xcc, 0x33, 0x33);

/// Open the GUI, optionally on a specific bundle group (used when the
/// Windows "Relaunch as admin" path starts the elevated copy).
pub fn run(group: Option<Group>) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 700.0])
            .with_min_inner_size([760.0, 520.0])
            .with_drag_and_drop(true)
            .with_icon(window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Fossroot - DoD PKI trust store manager",
        options,
        Box::new(move |cc| {
            // Zoom on top of the OS scale factor, rather than replacing it, so
            // high-DPI and Retina displays stay sharp.
            cc.egui_ctx.set_zoom_factor(1.15);
            Ok(Box::new(App::new(group.unwrap_or(Group::Dod))))
        }),
    )
}

fn window_icon() -> egui::IconData {
    let png = include_bytes!("../../../assets/icon/fossroot-256.png");
    match image::load_from_memory(png) {
        Ok(img) => {
            let img = img.into_rgba8();
            let (width, height) = img.dimensions();
            egui::IconData {
                rgba: img.into_raw(),
                width,
                height,
            }
        }
        Err(_) => egui::IconData::default(),
    }
}

struct Data {
    bundle: Arc<Bundle>,
    user: DiffReport,
    machine: DiffReport,
}

impl Data {
    fn report(&self, location: Location) -> &DiffReport {
        match location {
            Location::CurrentUser => &self.user,
            Location::LocalMachine => &self.machine,
        }
    }
}

/// Where the bundle comes from.
#[derive(Clone)]
enum Source {
    Online,
    File(PathBuf),
}

enum Msg {
    /// `generation` ties a result to the request that produced it, so a slow
    /// earlier load can never overwrite a newer one (e.g. after switching
    /// group twice).
    Loaded {
        generation: u64,
        result: Box<Result<Data, String>>,
    },
    Applied {
        generation: u64,
        result: Result<String, String>,
    },
}

// Ready(Data) is the steady state and dominates the app's lifetime, so the size
// gap versus the transient Loading/Failed variants is not worth a heap indirection.
#[allow(clippy::large_enum_variant)]
enum State {
    Loading,
    Ready(Data),
    Failed(String),
}

#[derive(Clone, Copy)]
enum Op {
    Install,
    Remove,
}

/// A destructive action awaiting the user's confirmation. Captures exactly
/// what was on screen when the button was clicked.
#[derive(Clone, Copy)]
struct PendingRemove {
    location: Location,
    group: Group,
    count: usize,
}

/// A pending action recorded during layout and executed afterwards.
enum Action {
    Reload,
    Apply(Op, Location),
    AskRemove(PendingRemove),
    LoadFile(PathBuf),
    UseOnline,
    Relaunch,
}

struct App {
    state: State,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    generation: u64,
    busy: bool,
    last_action: Option<Result<String, String>>,
    confirm_remove: Option<PendingRemove>,
    show_certs: bool,
    show_stale: bool,
    group: Group,
    source: Source,
    path_input: String,
    elevated: bool,
}

fn fetch_bundle(group: Group, source: &Source) -> Result<Bundle, String> {
    match source {
        Source::Online => Bundle::fetch_group(group).map_err(|e| e.to_string()),
        // The file decides its own group; the selector follows it.
        Source::File(path) => Bundle::from_file(path, None).map_err(|e| e.to_string()),
    }
}

/// Read both store locations and diff them against `bundle`.
fn diff_stores(bundle: Arc<Bundle>) -> Result<Data, String> {
    let now = chrono::Utc::now().timestamp();
    let store = platform();
    let read = |location: Location| -> Result<DiffReport, String> {
        let list = |kind| {
            store
                .list(SystemStore { location, kind })
                .map_err(|e| e.to_string())
        };
        Ok(diff::diff(
            bundle.group,
            &bundle.certs,
            &list(StoreKind::Root)?,
            &list(StoreKind::Ca)?,
            now,
        ))
    };
    let user = read(Location::CurrentUser)?;
    let machine = read(Location::LocalMachine)?;
    Ok(Data {
        bundle,
        user,
        machine,
    })
}

/// In-process install/remove of the reviewed bundle: used for the per-user
/// store, and for the machine store when this process is already elevated
/// (Windows relaunched via UAC, or root). Keeps going past a per-certificate
/// failure (e.g. clicking No at a Windows root prompt) and reports it.
fn apply_in_process(bundle: &Bundle, op: Op, location: Location) -> Result<String, String> {
    let data = diff_stores(Arc::new(bundle.clone()))?;
    let report = data.report(location);
    let store = platform();
    let mut done = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for e in &report.entries {
        let target = SystemStore {
            location,
            kind: e.store,
        };
        let result = match (op, e.status) {
            (Op::Install, CertStatus::Missing) => store.add(target, &e.cert.der).map(|()| true),
            (Op::Remove, CertStatus::Installed) => store.remove_by_sha1(target, &e.cert.sha1),
            _ => continue,
        };
        match result {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err(err) => failures.push(format!("{}: {err}", e.cert.display_name())),
        }
    }
    store.commit().map_err(|e| e.to_string())?;
    let verb = match op {
        Op::Install => "Installed",
        Op::Remove => "Removed",
    };
    if failures.is_empty() {
        Ok(format!("{verb} {done} certificates"))
    } else {
        Err(format!(
            "{verb} {done} certificates; {} failed ({}{})",
            failures.len(),
            failures[0],
            if failures.len() > 1 { ", ..." } else { "" }
        ))
    }
}

/// Machine-store writes from a non-elevated GUI go through the CLI under the
/// platform's native authorization prompt (macOS/Linux).
fn apply_elevated(group: Group, op: Op) -> Result<String, String> {
    let sub = match op {
        Op::Install => "install",
        Op::Remove => "remove",
    };
    elevate::run_elevated_cli(&elevate::cli_args(group, sub))
}

/// Whether a write to `location` needs the out-of-process elevated path.
fn needs_elevated_cli(location: Location, elevated: bool) -> bool {
    let needs_root = location == Location::LocalMachine || !platform_info().has_user_store;
    needs_root && !elevated
}

/// Whether a write to `location` can be performed at all from this process on
/// this platform (directly, or via the native prompt).
fn can_write(location: Location, elevated: bool) -> bool {
    !needs_elevated_cli(location, elevated) || elevate::can_run_elevated_cli()
}

fn location_name(location: Location) -> &'static str {
    let info = platform_info();
    match location {
        Location::CurrentUser => info.user_store_name,
        Location::LocalMachine => info.machine_store_name,
    }
}

impl App {
    fn new(group: Group) -> Self {
        let (tx, rx) = channel();
        let mut app = App {
            state: State::Loading,
            tx,
            rx,
            generation: 0,
            busy: false,
            last_action: None,
            confirm_remove: None,
            show_certs: false,
            show_stale: false,
            group,
            source: Source::Online,
            path_input: String::new(),
            elevated: is_elevated(),
        };
        app.reload();
        app
    }

    /// Start a fresh load; any result from an earlier request is ignored.
    fn reload(&mut self) {
        self.generation += 1;
        self.state = State::Loading;
        self.busy = false;
        self.confirm_remove = None;
        let (tx, group, source, generation) = (
            self.tx.clone(),
            self.group,
            self.source.clone(),
            self.generation,
        );
        std::thread::spawn(move || {
            let result = fetch_bundle(group, &source).and_then(|b| diff_stores(Arc::new(b)));
            let _ = tx.send(Msg::Loaded {
                generation,
                result: Box::new(result),
            });
        });
    }

    fn apply(&mut self, op: Op, location: Location) {
        let State::Ready(data) = &self.state else {
            return;
        };
        let bundle = Arc::clone(&data.bundle);
        let elevated_path = needs_elevated_cli(location, self.elevated);
        self.busy = true;
        self.last_action = None;
        let (tx, generation) = (self.tx.clone(), self.generation);
        std::thread::spawn(move || {
            let result = if elevated_path {
                apply_elevated(bundle.group, op)
            } else {
                apply_in_process(&bundle, op, location)
            };
            let _ = tx.send(Msg::Applied { generation, result });
            // Re-read the stores against the same verified bundle: no second
            // download, so the refresh shows exactly what changed.
            let _ = tx.send(Msg::Loaded {
                generation,
                result: Box::new(diff_stores(bundle)),
            });
        });
    }

    fn handle_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Loaded { generation, result } if generation == self.generation => {
                    self.busy = false;
                    self.state = match *result {
                        Ok(data) => {
                            self.group = data.bundle.group;
                            State::Ready(data)
                        }
                        Err(e) => State::Failed(e),
                    };
                }
                Msg::Applied { generation, result } if generation == self.generation => {
                    self.last_action = Some(result);
                }
                _ => {} // stale result from a superseded request
            }
        }
    }
}

fn status_chip(ui: &mut egui::Ui, status: CertStatus) {
    let (text, color) = match status {
        CertStatus::Installed => ("installed", GREEN),
        CertStatus::Missing => ("missing", AMBER),
        CertStatus::Expired => ("expired", Color32::GRAY),
    };
    ui.label(RichText::new(text).color(color).monospace());
}

fn summary_card(ui: &mut egui::Ui, title: &str, report: &DiffReport) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).strong());
            let usable = report.installed + report.missing;
            ui.label(
                RichText::new(format!("{}/{}", report.installed, usable))
                    .size(26.0)
                    .color(if report.missing == 0 { GREEN } else { AMBER }),
            );
            let mut sub = format!("{} missing", report.missing);
            if !report.stale.is_empty() {
                sub.push_str(&format!(", {} outdated", report.stale.len()));
            }
            ui.label(RichText::new(sub).weak());
        });
    });
}

/// Explanation shown under an Install button and as its hover text.
fn install_hint(location: Location, elevated: bool) -> String {
    let info = platform_info();
    match (location, info.has_user_store) {
        (Location::CurrentUser, true) if cfg!(windows) => {
            "No admin needed. Windows will ask you to confirm each new root certificate: click Yes."
                .into()
        }
        (Location::CurrentUser, true) => {
            format!(
                "No admin needed. Installs into your {}.",
                info.user_store_name
            )
        }
        _ if elevated => format!("Installs into the {}.", info.machine_store_name),
        _ if elevate::can_run_elevated_cli() => format!(
            "Requires administrator: {} will ask for your password.",
            info.os
        ),
        _ => "Requires administrator: click 'Relaunch as admin' first.".into(),
    }
}

/// A colored banner with a heading line and a detail line.
fn banner(ui: &mut egui::Ui, fill: Color32, text: Color32, heading: &str, detail: &str) {
    egui::Frame::group(ui.style()).fill(fill).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(heading).strong().size(16.0).color(text));
        if !detail.is_empty() {
            ui.label(RichText::new(detail).color(text));
        }
    });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_messages();
        if matches!(self.state, State::Loading) || self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        let info = platform_info();
        let elevated = self.elevated;
        // Everything that changes state is disabled while work is running or
        // the remove confirmation is open, so two actions can never overlap.
        let blocked = self.busy || self.confirm_remove.is_some();
        let mut action: Option<Action> = None;

        // Offline bundles: drop the DISA zip anywhere on the window.
        if !blocked {
            let dropped: Option<PathBuf> =
                ctx.input(|i| i.raw.dropped_files.iter().find_map(|f| f.path.clone()));
            if let Some(path) = dropped {
                action = Some(Action::LoadFile(path));
            }
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Fossroot").strong());
                ui.label(RichText::new("open-source DoD PKI trust store manager").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    egui::widgets::global_theme_preference_switch(ui);
                    if ui
                        .add_enabled(!blocked, egui::Button::new("Refresh"))
                        .on_hover_text("Download the latest bundle again and re-check this computer.")
                        .clicked()
                    {
                        action = Some(Action::Reload);
                    }
                    let mut new_group = self.group;
                    ui.add_enabled_ui(
                        !blocked && matches!(self.source, Source::Online),
                        |ui| {
                            egui::ComboBox::from_id_salt("group")
                                .selected_text(new_group.name())
                                .show_ui(ui, |ui| {
                                    for g in Group::ALL {
                                        ui.selectable_value(&mut new_group, g, g.name())
                                            .on_hover_text(match g {
                                                Group::Dod => "What almost everyone needs: CAC sites, OWA, MilConnect.",
                                                Group::Eca => "Commercial issuers approved by DoD (ECA certificates).",
                                                Group::Jitc => "Test PKI. Not for personal computers.",
                                                Group::Wcf => "TLS inspection PKI. Only behind a DoD proxy.",
                                            });
                                    }
                                });
                        },
                    );
                    ui.label(RichText::new("Bundle:").weak());
                    if new_group != self.group {
                        self.group = new_group;
                        action = Some(Action::Reload);
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::TopBottomPanel::bottom("footer").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                let who = if elevated {
                    "running as administrator"
                } else {
                    "running as a normal user"
                };
                ui.label(
                    RichText::new(format!(
                        "{} - {who} - Fossroot {}",
                        info.os,
                        env!("CARGO_PKG_VERSION")
                    ))
                    .weak()
                    .size(11.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(
                            "Unofficial community tool. Not affiliated with DISA or the DoD.",
                        )
                        .weak()
                        .size(11.0),
                    );
                });
            });
            ui.add_space(3.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| match &self.state {
            State::Loading => {
                ui.vertical_centered(|ui| {
                    ui.add_space(120.0);
                    ui.spinner();
                    ui.add_space(8.0);
                    ui.label(match &self.source {
                        Source::Online => format!(
                            "Downloading the latest {} bundle from dl.dod.cyber.mil and verifying it...",
                            self.group.name()
                        ),
                        Source::File(p) => format!("Verifying {} ...", p.display()),
                    });
                });
            }
            State::Failed(err) => {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    if let Some(Ok(msg)) = &self.last_action {
                        ui.colored_label(GREEN, msg);
                        ui.colored_label(RED, "...but re-reading the trust store afterwards failed:");
                    } else {
                        ui.colored_label(RED, "Could not load a verified bundle. Nothing on this computer was changed.");
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).monospace());
                    ui.add_space(10.0);
                    if ui.button("Try again").clicked() {
                        action = Some(Action::Reload);
                    }
                    ui.add_space(24.0);
                    ui.label(RichText::new("No internet access to dl.dod.cyber.mil?").strong());
                    ui.label(
                        "Download unclass-certificates_pkcs7_DoD.zip on another computer, then drop \
                         the zip on this window or paste its path here:",
                    );
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.path_input)
                                .hint_text("C:\\Users\\you\\Downloads\\unclass-certificates_pkcs7_DoD.zip")
                                .desired_width(460.0),
                        );
                        if ui
                            .add_enabled(!self.path_input.trim().is_empty(), egui::Button::new("Open bundle file"))
                            .clicked()
                        {
                            action = Some(Action::LoadFile(PathBuf::from(
                                self.path_input.trim().trim_matches('"'),
                            )));
                        }
                    });
                    if matches!(self.source, Source::File(_)) && ui.button("Use the online bundle instead").clicked() {
                        action = Some(Action::UseOnline);
                    }
                });
            }
            State::Ready(data) => {
                let bundle = &data.bundle;
                if let Some(warning) = bundle.group.warning() {
                    banner(ui, Color32::from_rgb(0x5c, 0x3a, 0x00), Color32::from_rgb(0xff, 0xcc, 0x66),
                        &format!("Caution: {}", bundle.group.name()), warning);
                    ui.add_space(6.0);
                }

                // --- the plain answer: is this computer set up? ---
                let locations: &[Location] = if info.has_user_store {
                    &[Location::CurrentUser, Location::LocalMachine]
                } else {
                    &[Location::LocalMachine]
                };
                let (trusted, total) = effective(data, info.has_user_store);
                if trusted == total {
                    banner(ui, Color32::from_rgb(0x12, 0x3d, 0x26), Color32::from_rgb(0xb8, 0xf0, 0xcc),
                        &format!("This computer trusts all {total} {} CAs.", bundle.group.name()),
                        "Nothing to do. If a site still fails, restart your browser (Firefox: see the README).");
                } else {
                    let best = locations[0];
                    banner(ui, Color32::from_rgb(0x4a, 0x2a, 0x05), Color32::from_rgb(0xff, 0xd9, 0xa0),
                        &format!("{} of {total} {} CAs are missing.", total - trusted, bundle.group.name()),
                        &format!("Click \"Install\" for the {} below. {}", location_name(best), install_hint(best, elevated)));
                }
                ui.add_space(6.0);

                // --- verification details ---
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("{} bundle v{}", bundle.group.name(), bundle.version))
                                .strong(),
                        );
                        ui.label(format!("- {} certificates -", bundle.certs.len()));
                        match &bundle.verify.manifest_signer {
                            Some(signer) if bundle.verify.manifest_signed => {
                                ui.label(RichText::new("signed manifest verified").color(GREEN))
                                    .on_hover_text(format!(
                                        "The checksum file is CMS-signed by the DoD PKI credential '{signer}', \
                                         which chains to a pinned DoD root, and the certificate file matches it."
                                    ));
                            }
                            _ => {
                                ui.label(RichText::new("no manifest (bare .p7b)").weak());
                            }
                        }
                        ui.label(
                            RichText::new(format!(
                                "all chains verify to pinned roots ({})",
                                bundle.verify.anchored_roots.join(", ")
                            ))
                            .color(GREEN),
                        );
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("source:").weak());
                        ui.label(RichText::new(&bundle.source).monospace().size(11.0));
                        if !bundle.zip_sha256.is_empty() {
                            ui.label(RichText::new("sha256:").weak());
                            ui.label(RichText::new(&bundle.zip_sha256).monospace().size(11.0));
                        }
                    });
                });
                ui.add_space(8.0);

                // --- summary cards ---
                ui.horizontal(|ui| {
                    for &loc in locations {
                        summary_card(ui, location_name(loc), data.report(loc));
                    }
                });
                if cfg!(windows) && elevated && info.has_user_store {
                    ui.label(RichText::new(format!(
                        "Running as administrator: \"{}\" is the account {}, which may not be \
                         the account you normally sign in with. Use the Local Machine store to \
                         cover every account.",
                        info.user_store_name,
                        std::env::var("USERNAME").unwrap_or_else(|_| "that started this window".into())
                    )).weak());
                }
                ui.add_space(8.0);

                // --- actions ---
                ui.horizontal_wrapped(|ui| {
                    for &loc in locations {
                        let missing = data.report(loc).missing;
                        if missing == 0 {
                            continue; // nothing to install here: no dead button
                        }
                        let label = if info.has_user_store {
                            format!("Install {missing} missing -> {}", location_name(loc))
                        } else {
                            format!("Install {missing} missing")
                        };
                        if ui
                            .add_enabled(
                                !blocked && missing > 0 && can_write(loc, elevated),
                                egui::Button::new(label),
                            )
                            .on_hover_text(install_hint(loc, elevated))
                            .on_disabled_hover_text(if missing == 0 {
                                "Nothing missing here.".to_string()
                            } else {
                                install_hint(loc, elevated)
                            })
                            .clicked()
                        {
                            action = Some(Action::Apply(Op::Install, loc));
                        }
                    }
                    if cfg!(windows)
                        && !elevated
                        && ui
                            .add_enabled(!blocked, egui::Button::new("Relaunch as admin"))
                            .on_hover_text("Opens an administrator copy of Fossroot (UAC prompt) for Local Machine changes, then closes this one.")
                            .clicked()
                    {
                        action = Some(Action::Relaunch);
                    }
                    for &loc in locations {
                        let installed = data.report(loc).installed;
                        let label = if info.has_user_store {
                            format!("Remove all ({})", location_name(loc))
                        } else {
                            "Remove all".to_string()
                        };
                        if ui
                            .add_enabled(
                                !blocked && installed > 0 && can_write(loc, elevated),
                                egui::Button::new(label),
                            )
                            .on_hover_text("Removes every certificate in the current bundle from this store, whoever installed it. Nothing else is touched.")
                            .on_disabled_hover_text(if installed == 0 {
                                "None of this bundle's certificates are in this store.".to_string()
                            } else {
                                install_hint(loc, elevated)
                            })
                            .clicked()
                        {
                            action = Some(Action::AskRemove(PendingRemove {
                                location: loc,
                                group: bundle.group,
                                count: installed,
                            }));
                        }
                    }
                    if self.busy {
                        ui.spinner();
                        ui.label("Working... (answer any Windows or password prompts)");
                    }
                });
                if let Some(result) = &self.last_action {
                    match result {
                        Ok(msg) => ui.colored_label(GREEN, msg),
                        Err(e) => ui.colored_label(RED, e),
                    };
                }
                if !info.has_user_store {
                    ui.label(
                        RichText::new(format!(
                            "{} has a single system-wide trust store; changes need administrator \
                             authorization and apply to every user and application that uses the OS store.",
                            info.os
                        ))
                        .weak(),
                    );
                }

                // --- outdated (stale) DoD CAs ---
                let stale: Vec<_> = locations.iter().flat_map(|l| data.report(*l).stale.iter().map(move |s| (*l, s))).collect();
                if !stale.is_empty() {
                    ui.add_space(6.0);
                    ui.checkbox(&mut self.show_stale, format!(
                        "{} outdated DoD CA certificate(s) that DISA no longer publishes",
                        stale.len()
                    ));
                    if self.show_stale {
                        for (loc, s) in &stale {
                            ui.label(RichText::new(format!("{}: {}", location_name(*loc), s.subject)).monospace().size(11.0));
                        }
                        ui.label(RichText::new(
                            "They are harmless to leave. To remove them, run `fossroot install --prune` \
                             (add --machine for the machine store).").weak());
                    }
                }
                ui.add_space(8.0);

                // --- certificate table ---
                ui.checkbox(&mut self.show_certs, "Show certificate details");
                if self.show_certs {
                    ui.add_space(4.0);
                    let mut table = TableBuilder::new(ui)
                        .striped(true)
                        .column(Column::remainder().at_least(220.0))
                        .column(Column::auto().at_least(50.0))
                        .column(Column::auto().at_least(80.0));
                    for _ in locations {
                        table = table.column(Column::auto().at_least(80.0));
                    }
                    let mut titles = vec!["Certificate", "Store", "Expires"];
                    if info.has_user_store {
                        titles.extend(["User", "Machine"]);
                    } else {
                        titles.push("Status");
                    }
                    table
                        .header(22.0, |mut header| {
                            for title in titles {
                                header.col(|ui| {
                                    ui.label(RichText::new(title).strong());
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(20.0, data.user.entries.len(), |mut row| {
                                let i = row.index();
                                let ue = &data.user.entries[i];
                                row.col(|ui| {
                                    ui.label(ue.cert.display_name())
                                        .on_hover_text(format!(
                                            "{}\nsha256 {}",
                                            ue.cert.subject,
                                            fossroot_core::certs::hex(&ue.cert.sha256)
                                        ));
                                });
                                row.col(|ui| {
                                    ui.label(match ue.store {
                                        StoreKind::Root => "ROOT",
                                        StoreKind::Ca => "CA",
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(fossroot_core::certs::format_unix(ue.cert.not_after));
                                });
                                for &loc in locations {
                                    let status = data.report(loc).entries[i].status;
                                    row.col(|ui| status_chip(ui, status));
                                }
                            });
                        });
                }
                if matches!(self.source, Source::File(_)) {
                    ui.add_space(8.0);
                    if ui.add_enabled(!blocked, egui::Button::new("Use the online bundle instead")).clicked() {
                        action = Some(Action::UseOnline);
                    }
                } else {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Offline? Drop a DISA bundle zip on this window to verify and use it.").weak().size(11.0));
                }
            }
            });
        });

        match action {
            Some(Action::Reload) => {
                self.last_action = None;
                self.reload();
            }
            Some(Action::Apply(op, location)) => self.apply(op, location),
            Some(Action::AskRemove(p)) => self.confirm_remove = Some(p),
            Some(Action::LoadFile(path)) => {
                self.last_action = None;
                self.source = Source::File(path);
                self.reload();
            }
            Some(Action::UseOnline) => {
                self.last_action = None;
                self.source = Source::Online;
                self.reload();
            }
            Some(Action::Relaunch) => match elevate::relaunch_elevated(self.group) {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.last_action = Some(Err(e)),
            },
            None => {}
        }

        // --- remove confirmation ---
        if let Some(pending) = self.confirm_remove {
            let mut decision: Option<bool> = None;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                decision = Some(false);
            }
            egui::Window::new("Remove certificates?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!(
                        "Remove {} {} certificates from the {}?",
                        pending.count,
                        pending.group.name(),
                        location_name(pending.location)
                    ));
                    ui.add_space(4.0);
                    ui.label(
                        "Every certificate in the current bundle is removed from this store, \
                         whoever installed it. Nothing else is touched.\n\
                         CAC-enabled sites stop working in apps that rely on this store until \
                         you install again.",
                    );
                    if needs_elevated_cli(pending.location, elevated) {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("You will be asked for an administrator password.")
                                .weak(),
                        );
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            decision = Some(false);
                        }
                        if ui
                            .button(RichText::new(format!("Remove {}", pending.count)).color(RED))
                            .clicked()
                        {
                            decision = Some(true);
                        }
                    });
                });
            match decision {
                Some(true) => {
                    self.confirm_remove = None;
                    // Only act if the screen still shows what was confirmed.
                    if matches!(&self.state, State::Ready(d) if d.bundle.group == pending.group) {
                        self.apply(Op::Remove, pending.location);
                    }
                }
                Some(false) => self.confirm_remove = None,
                None => {}
            }
        }
    }
}

/// Bundle CAs (non-expired) trusted through either store.
fn effective(data: &Data, has_user_store: bool) -> (usize, usize) {
    if !has_user_store {
        return (
            data.machine.installed,
            data.machine.installed + data.machine.missing,
        );
    }
    let pairs = data.user.entries.iter().zip(data.machine.entries.iter());
    let trusted = pairs
        .clone()
        .filter(|(u, m)| u.status == CertStatus::Installed || m.status == CertStatus::Installed)
        .count();
    let expired = pairs
        .filter(|(u, m)| u.status == CertStatus::Expired && m.status == CertStatus::Expired)
        .count();
    (trusted, data.user.entries.len() - expired)
}
