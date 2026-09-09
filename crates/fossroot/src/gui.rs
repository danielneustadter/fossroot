//! Fossroot GUI (egui/eframe). Same core as the CLI: verify first, show a full
//! diff, change nothing without an explicit click.
//!
//! The layout adapts to the platform's trust-store model reported by
//! [`fossroot_core::platform_info`]: Windows and macOS get a per-user card and
//! a machine-wide card; Linux, which has a single system-wide store, gets one.

use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use fossroot_core::store::{platform, Location, StoreKind, SystemStore, TrustStore};
use fossroot_core::{diff, is_elevated, platform_info, Bundle, CertStatus, DiffReport, Group};

use crate::elevate;

const GREEN: Color32 = Color32::from_rgb(0x2e, 0x9e, 0x5b);
const AMBER: Color32 = Color32::from_rgb(0xd9, 0x77, 0x06);
const RED: Color32 = Color32::from_rgb(0xcc, 0x33, 0x33);

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 680.0])
            .with_min_inner_size([760.0, 500.0])
            .with_icon(window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Fossroot — DoD PKI trust store manager",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_pixels_per_point(1.15);
            Ok(Box::new(App::new()))
        }),
    )
}

fn window_icon() -> egui::IconData {
    let png = include_bytes!("../../../assets/icon/fossroot-256.png");
    let img = image::load_from_memory(png)
        .expect("embedded icon is a valid PNG")
        .into_rgba8();
    let (width, height) = img.dimensions();
    egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }
}

struct Data {
    bundle: Bundle,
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

enum Msg {
    // Boxed: Data is large, so keep the enum variants uniform in size.
    Loaded(Box<Result<Data, String>>),
    Applied(Result<String, String>),
}

// Ready(Data) is the steady state and dominates the app's lifetime, so the size
// gap versus the transient Loading/Failed variants is not worth a heap indirection.
#[allow(clippy::large_enum_variant)]
enum State {
    Loading,
    Ready(Data),
    Failed(String),
}

/// A pending privileged/destructive action awaiting the user's click.
#[derive(Clone, Copy)]
enum Action {
    Reload,
    Install(Location),
    AskRemove(Location),
}

struct App {
    state: State,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    busy: bool,
    last_action: Option<Result<String, String>>,
    confirm_remove: Option<Location>,
    show_certs: bool,
    group: Group,
}

fn load_data(group: Group) -> Result<Data, String> {
    let bundle = Bundle::fetch_group(group).map_err(|e| e.to_string())?;
    let now = chrono::Utc::now().timestamp();
    let store = platform();
    let mut reports = Vec::new();
    for location in [Location::CurrentUser, Location::LocalMachine] {
        let in_root = store
            .list(SystemStore {
                location,
                kind: StoreKind::Root,
            })
            .map_err(|e| e.to_string())?;
        let in_ca = store
            .list(SystemStore {
                location,
                kind: StoreKind::Ca,
            })
            .map_err(|e| e.to_string())?;
        reports.push(diff::diff(&bundle.certs, &in_root, &in_ca, now));
    }
    let machine = reports.pop().unwrap();
    let user = reports.pop().unwrap();
    Ok(Data {
        bundle,
        user,
        machine,
    })
}

/// In-process install: used for the per-user store, and for the machine store
/// when this process is already elevated (Windows relaunched via UAC, or root).
fn apply_install(group: Group, location: Location) -> Result<String, String> {
    let data = load_data(group)?;
    let report = data.report(location);
    let store = platform();
    let mut added = 0usize;
    for e in report
        .entries
        .iter()
        .filter(|e| e.status == CertStatus::Missing)
    {
        store
            .add(
                SystemStore {
                    location,
                    kind: e.store,
                },
                &e.cert.der,
            )
            .map_err(|e| e.to_string())?;
        added += 1;
    }
    store.commit().map_err(|e| e.to_string())?;
    Ok(format!("Installed {added} certificates"))
}

fn apply_remove(group: Group, location: Location) -> Result<String, String> {
    let data = load_data(group)?;
    let report = data.report(location);
    let store = platform();
    let mut removed = 0usize;
    for e in report
        .entries
        .iter()
        .filter(|e| e.status == CertStatus::Installed)
    {
        if store
            .remove_by_sha1(
                SystemStore {
                    location,
                    kind: e.store,
                },
                &e.cert.sha1,
            )
            .map_err(|e| e.to_string())?
        {
            removed += 1;
        }
    }
    store.commit().map_err(|e| e.to_string())?;
    Ok(format!("Removed {removed} certificates"))
}

/// Machine-store writes from a non-elevated GUI go through the CLI under the
/// platform's native authorization prompt (macOS/Linux).
fn apply_install_elevated(group: Group, _location: Location) -> Result<String, String> {
    elevate::run_elevated_cli(&elevate::cli_args(group, "install"))
}

fn apply_remove_elevated(group: Group, _location: Location) -> Result<String, String> {
    elevate::run_elevated_cli(&elevate::cli_args(group, "remove"))
}

/// Whether a write to `location` needs the out-of-process elevated path.
fn needs_elevated_cli(location: Location) -> bool {
    let needs_root = location == Location::LocalMachine || !platform_info().has_user_store;
    needs_root && !is_elevated()
}

/// Whether a write to `location` can be performed at all from this process on
/// this platform (directly, or via the native prompt).
fn can_write(location: Location) -> bool {
    !needs_elevated_cli(location) || elevate::can_run_elevated_cli()
}

fn location_name(location: Location) -> &'static str {
    let info = platform_info();
    match location {
        Location::CurrentUser => info.user_store_name,
        Location::LocalMachine => info.machine_store_name,
    }
}

impl App {
    fn new() -> Self {
        let (tx, rx) = channel();
        let app = App {
            state: State::Loading,
            tx,
            rx,
            busy: false,
            last_action: None,
            confirm_remove: None,
            show_certs: true,
            group: Group::Dod,
        };
        app.spawn_load();
        app
    }

    fn spawn_load(&self) {
        let (tx, group) = (self.tx.clone(), self.group);
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Loaded(Box::new(load_data(group))));
        });
    }

    fn spawn_apply(
        &mut self,
        f: fn(Group, Location) -> Result<String, String>,
        location: Location,
    ) {
        self.busy = true;
        self.last_action = None;
        let (tx, group) = (self.tx.clone(), self.group);
        std::thread::spawn(move || {
            let result = f(group, location);
            let _ = tx.send(Msg::Applied(result));
            let _ = tx.send(Msg::Loaded(Box::new(load_data(group))));
        });
    }

    fn install(&mut self, location: Location) {
        if needs_elevated_cli(location) {
            self.spawn_apply(apply_install_elevated, location);
        } else {
            self.spawn_apply(apply_install, location);
        }
    }

    fn remove(&mut self, location: Location) {
        if needs_elevated_cli(location) {
            self.spawn_apply(apply_remove_elevated, location);
        } else {
            self.spawn_apply(apply_remove, location);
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
                sub.push_str(&format!(", {} stale", report.stale.len()));
            }
            ui.label(RichText::new(sub).weak());
        });
    });
}

/// Hover text explaining what clicking "Install → <store>" will do here.
fn install_hint(location: Location) -> String {
    let info = platform_info();
    match (location, info.has_user_store) {
        (Location::CurrentUser, true) if cfg!(windows) => {
            "No admin needed. Windows will ask you to confirm each new root certificate.".into()
        }
        (Location::CurrentUser, true) => {
            format!(
                "No admin needed. Installs into your {}.",
                info.user_store_name
            )
        }
        _ if is_elevated() => format!("Installs into the {}.", info.machine_store_name),
        _ if elevate::can_run_elevated_cli() => format!(
            "Requires administrator: {} will ask for your password, then run \
             'fossroot install --machine'.",
            info.os
        ),
        _ => "Requires administrator — use 'Relaunch as admin'.".into(),
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Loaded(result) => {
                    self.busy = false;
                    self.state = match *result {
                        Ok(data) => State::Ready(data),
                        Err(e) => State::Failed(e),
                    };
                }
                Msg::Applied(result) => self.last_action = Some(result),
            }
        }
        if matches!(self.state, State::Loading) || self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        let info = platform_info();

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Fossroot").strong());
                ui.label(RichText::new("open-source DoD PKI trust store manager").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    egui::widgets::global_theme_preference_switch(ui);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("⟳ Refresh"))
                        .clicked()
                    {
                        self.state = State::Loading;
                        self.spawn_load();
                    }
                    // Bundle-group selector — switching reloads.
                    let mut new_group = self.group;
                    ui.add_enabled_ui(!self.busy, |ui| {
                        egui::ComboBox::from_id_salt("group")
                            .selected_text(new_group.name())
                            .show_ui(ui, |ui| {
                                for g in Group::ALL {
                                    ui.selectable_value(&mut new_group, g, g.name());
                                }
                            });
                    });
                    ui.label(RichText::new("Bundle:").weak());
                    if new_group != self.group {
                        self.group = new_group;
                        self.state = State::Loading;
                        self.spawn_load();
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::TopBottomPanel::bottom("footer").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · {} · Fossroot {}",
                        info.os,
                        if is_elevated() {
                            "running as administrator"
                        } else {
                            "running as a normal user"
                        },
                        env!("CARGO_PKG_VERSION")
                    ))
                    .weak()
                    .size(11.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(
                            "Unofficial community tool — not affiliated with DISA or the DoD.",
                        )
                        .weak()
                        .size(11.0),
                    );
                });
            });
            ui.add_space(3.0);
        });

        // Actions are recorded here and executed after the panel closure, since
        // the closure holds an immutable borrow of self.state.
        let mut action: Option<Action> = None;
        let mut relaunch = false;
        let mut show_certs = self.show_certs;
        let busy = self.busy;

        egui::CentralPanel::default().show(ctx, |ui| match &self.state {
            State::Loading => {
                ui.vertical_centered(|ui| {
                    ui.add_space(120.0);
                    ui.spinner();
                    ui.add_space(8.0);
                    ui.label("Fetching the latest DoD bundle from dl.dod.cyber.mil and verifying it…");
                });
            }
            State::Failed(err) => {
                ui.vertical_centered(|ui| {
                    ui.add_space(100.0);
                    ui.colored_label(RED, "Verification or download failed — nothing was changed.");
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).monospace());
                    ui.add_space(10.0);
                    if ui.button("Try again").clicked() {
                        action = Some(Action::Reload);
                    }
                });
            }
            State::Ready(data) => {
                let bundle = &data.bundle;
                // --- test-PKI warning ---
                if bundle.group.is_test_pki() {
                    egui::Frame::group(ui.style())
                        .fill(Color32::from_rgb(0x5c, 0x3a, 0x00))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "⚠ {} is a TEST PKI — for interoperability testing only. \
                                     Do not install into a production trust store.",
                                    bundle.group.name()
                                ))
                                .strong()
                                .color(Color32::from_rgb(0xff, 0xcc, 0x66)),
                            );
                        });
                    ui.add_space(6.0);
                }
                // --- verification banner ---
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("{} bundle v{}", bundle.group.name(), bundle.version))
                                .strong(),
                        );
                        ui.label(format!("· {} certificates ·", bundle.certs.len()));
                        if bundle.verify.manifest_signed {
                            ui.label(
                                RichText::new("✔ DISA manifest signature verified").color(GREEN),
                            );
                        }
                        let anchor_word = if bundle.group == Group::Dod {
                            "pinned roots"
                        } else {
                            "manifest-anchored roots"
                        };
                        ui.label(
                            RichText::new(format!(
                                "✔ all chains verify to {anchor_word} ({})",
                                bundle.verify.anchored_roots.join(", ")
                            ))
                            .color(GREEN),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("zip sha256:").weak());
                        ui.label(RichText::new(&bundle.zip_sha256).monospace().size(11.0));
                    });
                });
                ui.add_space(8.0);

                // --- summary cards ---
                // Which store locations are real, distinct targets here.
                let locations: &[Location] = if info.has_user_store {
                    &[Location::CurrentUser, Location::LocalMachine]
                } else {
                    &[Location::LocalMachine]
                };
                ui.horizontal(|ui| {
                    for &loc in locations {
                        summary_card(ui, location_name(loc), data.report(loc));
                    }
                });
                ui.add_space(8.0);

                // --- actions ---
                ui.horizontal_wrapped(|ui| {
                    for &loc in locations {
                        let missing = data.report(loc).missing;
                        let label = if info.has_user_store {
                            format!("Install {missing} missing → {}", location_name(loc))
                        } else {
                            format!("Install {missing} missing")
                        };
                        if ui
                            .add_enabled(
                                !busy && missing > 0 && can_write(loc),
                                egui::Button::new(label),
                            )
                            .on_hover_text(install_hint(loc))
                            .on_disabled_hover_text(install_hint(loc))
                            .clicked()
                        {
                            action = Some(Action::Install(loc));
                        }
                    }
                    if cfg!(windows)
                        && !is_elevated()
                        && ui
                            .add_enabled(!busy, egui::Button::new("🛡 Relaunch as admin"))
                            .on_hover_text("Opens an elevated copy of Fossroot (UAC prompt) for Local Machine changes.")
                            .clicked()
                    {
                        relaunch = true;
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
                                !busy && installed > 0 && can_write(loc),
                                egui::Button::new(label),
                            )
                            .on_hover_text("Removes exactly the certificates in the current DISA bundle — nothing else.")
                            .clicked()
                        {
                            action = Some(Action::AskRemove(loc));
                        }
                    }
                    if busy {
                        ui.spinner();
                    }
                    if let Some(result) = &self.last_action {
                        match result {
                            Ok(msg) => ui.colored_label(GREEN, msg),
                            Err(e) => ui.colored_label(RED, e),
                        };
                    }
                });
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
                ui.add_space(8.0);

                // --- certificate table ---
                ui.checkbox(&mut show_certs, "Show certificate details");
                if show_certs {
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
            }
        });

        self.show_certs = show_certs;
        if relaunch {
            elevate::relaunch_elevated();
        }
        match action {
            Some(Action::Reload) => {
                self.state = State::Loading;
                self.spawn_load();
            }
            Some(Action::Install(location)) => self.install(location),
            Some(Action::AskRemove(location)) => self.confirm_remove = Some(location),
            None => {}
        }

        // --- remove confirmation modal ---
        if let Some(location) = self.confirm_remove {
            let mut decision: Option<bool> = None;
            egui::Window::new("Remove all bundle certificates?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!(
                        "This removes every certificate from the current DISA bundle from the\n\
                         {} — exactly what Fossroot manages, nothing else.\n\
                         You can reinstall at any time.",
                        location_name(location)
                    ));
                    if needs_elevated_cli(location) {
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
                        if ui.button(RichText::new("Remove them").color(RED)).clicked() {
                            decision = Some(true);
                        }
                    });
                });
            match decision {
                Some(true) => {
                    self.confirm_remove = None;
                    self.remove(location);
                }
                Some(false) => self.confirm_remove = None,
                None => {}
            }
        }
    }
}
