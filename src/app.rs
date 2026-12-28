// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

//! The window: findings, timeline, devices and files of one bundle.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

use eframe::egui::{self, Align, Color32, Layout, RichText};

use crate::analyze::{Analysis, Severity, analyze, id_of};
use crate::bundle::{Bundle, Level};
use crate::lang::Lang;
use crate::report;

/// A page of the window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Findings,
    Timeline,
    System,
    Files,
}

/// What the timeline shows.
#[derive(Default)]
struct Filter {
    text: String,
    problems: bool,
    /// Without the daemon's log.
    activity: bool,
}

/// The bundle on the screen.
struct Opened {
    bundle: Bundle,
    analysis: Analysis,
    /// The indices of the lines that pass the filter.
    shown: Vec<usize>,
    line: Option<usize>,
    /// Scroll the timeline to the selected line.
    jump: bool,
    file: usize,
    file_filter: String,
}

/// The program.
pub struct App {
    lang: Lang,
    page: Page,
    filter: Filter,
    opened: Option<Opened>,
    loading: Option<Receiver<anyhow::Result<Bundle>>>,
    error: Option<String>,
}

impl App {
    #[must_use]
    pub fn new(ctx: &egui::Context, path: Option<&Path>, lang: Lang) -> Self {
        style(ctx);
        let mut app = Self {
            lang,
            page: Page::Findings,
            filter: Filter::default(),
            opened: None,
            loading: None,
            error: None,
        };
        if let Some(path) = path {
            app.load(ctx, path.to_owned());
        }
        app
    }

    /// Read a bundle beside the window, which stays usable.
    fn load(&mut self, ctx: &egui::Context, path: PathBuf) {
        let (send, receive) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = send.send(Bundle::open(&path));
            ctx.request_repaint();
        });
        self.loading = Some(receive);
        self.error = None;
    }

    /// Show a bundle.
    pub fn show_bundle(&mut self, bundle: Bundle) {
        let analysis = analyze(&bundle, self.lang);
        self.opened = Some(Opened {
            bundle,
            analysis,
            shown: Vec::new(),
            line: None,
            jump: false,
            file: 0,
            file_filter: String::new(),
        });
        self.page = Page::Findings;
        self.filter = Filter::default();
        self.apply_filter();
    }

    fn apply_filter(&mut self) {
        let Some(opened) = &mut self.opened else {
            return;
        };
        let wanted = self.filter.text.trim().to_lowercase();
        opened.shown = opened
            .bundle
            .events
            .iter()
            .enumerate()
            .filter(|(_, event)| {
                (!self.filter.problems || event.level > Level::Info)
                    && (!self.filter.activity || event.activity)
                    && (wanted.is_empty()
                        || event.text.to_lowercase().contains(&wanted)
                        || event.topic.to_lowercase().contains(&wanted))
            })
            .map(|(index, _)| index)
            .collect();
    }

    fn receive(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .first()
                .map(|file| file.path().to_owned())
        });
        if let Some(path) = dropped {
            self.load(ctx, path);
        }
        let Some(loaded) = self.loading.as_ref().and_then(|l| l.try_recv().ok()) else {
            return;
        };
        self.loading = None;
        match loaded {
            Ok(bundle) => self.show_bundle(bundle),
            Err(error) => self.error = Some(format!("{error:#}")),
        }
    }

    fn choose(&mut self, ctx: &egui::Context) {
        let picked = rfd::FileDialog::new()
            .add_filter(
                self.lang.pick("Diagnosepaket", "Diagnostics bundle"),
                &["zip"],
            )
            .pick_file();
        if let Some(path) = picked {
            self.load(ctx, path);
        }
    }

    fn open_button(&mut self, ui: &mut egui::Ui) {
        let label = self.lang.pick("Paket öffnen", "Open bundle");
        let ready = self.loading.is_none();
        if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
            self.choose(&ui.ctx().clone());
        }
        if !ready {
            ui.spinner();
        }
    }

    fn bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            self.open_button(ui);
            if let Some(opened) = &self.opened {
                for (page, name) in [
                    (Page::Findings, lang.pick("Befunde", "Findings")),
                    (Page::Timeline, lang.pick("Ablauf", "Timeline")),
                    (Page::System, lang.pick("System", "System")),
                    (Page::Files, lang.pick("Dateien", "Files")),
                ] {
                    if ui.selectable_label(self.page == page, name).clicked() {
                        self.page = page;
                    }
                }
                ui.separator();
                let copy = lang.pick("Bericht kopieren", "Copy report");
                if ui.button(copy).clicked() {
                    ui.ctx()
                        .copy_text(report::markdown(&opened.bundle, &opened.analysis, lang));
                }
            }
        });
        ui.horizontal(|ui| {
            if let Some(opened) = &self.opened {
                ui.weak(&opened.bundle.name);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let other = match lang {
                    Lang::De => Lang::En,
                    Lang::En => Lang::De,
                };
                if ui.button(lang.pick("English", "Deutsch")).clicked() {
                    self.lang = other;
                    if let Some(opened) = &mut self.opened {
                        opened.analysis = analyze(&opened.bundle, other);
                    }
                }
            });
        });
        if let Some(error) = &self.error {
            let text = format!(
                "{}: {error}",
                lang.pick(
                    "Das Paket lässt sich nicht öffnen",
                    "The bundle cannot be opened"
                )
            );
            ui.colored_label(colour(ui, Severity::Serious), text);
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.3);
            ui.heading(self.lang.pick(
                "Diagnosepaket hierher ziehen",
                "Drop a diagnostics bundle here",
            ));
            ui.label(self.lang.pick(
                "Die ZIP-Datei aus Ferrosky unter Hilfe > Diagnosepaket erstellen oder System > Problem melden.",
                "The zip file from Ferrosky, made with Help > Create diagnostics bundle or System > Report a problem.",
            ));
            ui.weak(self.lang.pick(
                "Das Paket bleibt auf diesem Rechner.",
                "The bundle stays on this computer.",
            ));
        });
    }

    fn findings(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let Some(opened) = &mut self.opened else {
            return;
        };
        let mut go = None;
        let mut file = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if opened.analysis.findings.is_empty() {
                    ui.label(lang.pick(
                        "Nichts Auffälliges gefunden. Unter Ablauf steht, was Ferrosky getan hat.",
                        "Nothing stands out. The timeline shows what Ferrosky did.",
                    ));
                }
                for finding in &opened.analysis.findings {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(
                                colour(ui, finding.severity),
                                RichText::new(report::severity(finding.severity, lang)).strong(),
                            );
                            ui.strong(&finding.title);
                        });
                        if !finding.detail.is_empty() {
                            ui.label(&finding.detail);
                        }
                        ui.horizontal_wrapped(|ui| {
                            let when = report::when(&opened.analysis, finding, lang);
                            if !when.is_empty() {
                                ui.weak(when);
                            }
                            if let Some(first) = finding.first
                                && ui
                                    .button(lang.pick("Im Ablauf zeigen", "Show in the timeline"))
                                    .clicked()
                            {
                                go = Some(first);
                            }
                            if let Some(name) = &finding.file
                                && ui
                                    .button(lang.pick("Datei zeigen", "Show the file"))
                                    .clicked()
                            {
                                file = opened.bundle.files.iter().position(|f| f.name == *name);
                            }
                        });
                    });
                }
            });
        if let Some(index) = file {
            opened.file = index;
            opened.file_filter.clear();
            self.page = Page::Files;
        }
        if let Some(at) = go {
            let index = opened.bundle.events.partition_point(|event| event.at < at);
            opened.line = Some(index.min(opened.bundle.events.len().saturating_sub(1)));
            opened.jump = true;
            self.page = Page::Timeline;
            self.filter = Filter::default();
            self.apply_filter();
        }
    }

    /// The search line of the timeline.
    fn search(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            let search = egui::TextEdit::singleline(&mut self.filter.text)
                .hint_text(lang.pick(
                    "Suchen, z. B. mount oder autofocus",
                    "Search, e.g. mount or autofocus",
                ))
                .desired_width(280.0);
            changed |= ui.add(search).changed();
            changed |= ui
                .checkbox(
                    &mut self.filter.problems,
                    lang.pick("Nur Probleme", "Only problems"),
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.filter.activity,
                    lang.pick("Ohne Programmlog", "Without the program log"),
                )
                .changed();
            if let Some(opened) = &self.opened {
                ui.weak(format!(
                    "{} / {}",
                    opened.shown.len(),
                    opened.bundle.events.len()
                ));
            }
        });
        if changed {
            self.apply_filter();
        }
    }

    fn timeline(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        self.search(ui);
        let Some(opened) = &mut self.opened else {
            return;
        };
        let mut only = None;
        if let Some(event) = opened.line.and_then(|line| opened.bundle.events.get(line)) {
            egui::Panel::bottom("line").resizable(true).show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(180.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.strong(format!(
                            "{}  {}",
                            opened.analysis.time(event.at),
                            event.topic
                        ));
                        ui.add(egui::Label::new(&event.text).wrap().selectable(true));
                        if let Some(id) = id_of(&event.text)
                            && ui
                                .button(
                                    lang.pick("Nur diesen Vorgang zeigen", "Show only this action"),
                                )
                                .clicked()
                        {
                            only = Some(id.to_owned());
                        }
                    });
            });
        }
        // The rows must be as high as the scroll area believes.
        let height = 20.0;
        ui.spacing_mut().interact_size.y = height;
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.spacing_mut().button_padding.y = 1.0;
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if std::mem::take(&mut opened.jump)
            && let Some(line) = opened.line
        {
            let row = opened.shown.partition_point(|index| *index < line);
            #[expect(clippy::cast_precision_loss, reason = "a scroll position")]
            let top = row.saturating_sub(4) as f32 * (height + ui.spacing().item_spacing.y);
            area = area.vertical_scroll_offset(top);
        }
        area.show_rows(ui, height, opened.shown.len(), |ui, rows| {
            for index in opened.shown.get(rows).into_iter().flatten() {
                let Some(event) = opened.bundle.events.get(*index) else {
                    continue;
                };
                let mut text = format!(
                    "{}  {:<9} {}",
                    opened.analysis.time(event.at),
                    event.topic,
                    event.text
                );
                if event.times > 1 {
                    let _ = write!(text, "  (x{})", event.times);
                }
                let mut text = RichText::new(text).monospace();
                match event.level {
                    Level::Error => text = text.color(colour(ui, Severity::Serious)),
                    Level::Warning => text = text.color(colour(ui, Severity::Warning)),
                    Level::Info => {}
                }
                let row = egui::Button::selectable(opened.line == Some(*index), text)
                    .truncate()
                    .min_size(egui::vec2(ui.available_width(), height));
                if ui.add(row).clicked() {
                    opened.line = Some(*index);
                }
            }
        });
        if let Some(id) = only {
            self.filter = Filter {
                text: id,
                ..Filter::default()
            };
            self.apply_filter();
        }
    }

    fn system(&self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let Some(opened) = &self.opened else {
            return;
        };
        let analysis = &opened.analysis;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading(lang.pick("Rechner", "Computer"));
                egui::Grid::new("facts").num_columns(2).show(ui, |ui| {
                    for (name, value) in &analysis.facts {
                        ui.weak(name);
                        ui.label(value);
                        ui.end_row();
                    }
                });
                ui.add_space(16.0);
                ui.heading(lang.pick("Geräte", "Devices"));
                if analysis.devices.is_empty() {
                    ui.label(lang.pick(
                        "Beim Erstellen des Pakets war kein Gerät verbunden.",
                        "No device was connected when the bundle was made.",
                    ));
                }
                egui::Grid::new("devices")
                    .num_columns(4)
                    .striped(true)
                    .show(ui, |ui| {
                        for device in &analysis.devices {
                            ui.strong(&device.kind);
                            ui.label(&device.name);
                            ui.label(&device.backend);
                            ui.label(device.driver.trim());
                            ui.end_row();
                        }
                    });
                if !analysis.sessions.is_empty() {
                    ui.add_space(16.0);
                    ui.heading(lang.pick("Sitzungen", "Sessions"));
                    for session in &analysis.sessions {
                        ui.label(session);
                    }
                }
            });
    }

    fn files(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let Some(opened) = &mut self.opened else {
            return;
        };
        egui::Panel::left("files")
            .default_size(300.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (index, file) in opened.bundle.files.iter().enumerate() {
                            let row = egui::Button::selectable(index == opened.file, &file.name)
                                .truncate();
                            let row = ui.add(row).on_hover_text(format!("{} Byte", file.size));
                            if row.clicked() {
                                opened.file = index;
                            }
                        }
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            let Some(file) = opened.bundle.files.get(opened.file) else {
                return;
            };
            let Some(text) = &file.text else {
                ui.label(lang.pick("Diese Datei ist kein Text.", "This file is not a text."));
                return;
            };
            ui.add(
                egui::TextEdit::singleline(&mut opened.file_filter)
                    .hint_text(lang.pick("Zeilen mit ...", "Lines with ..."))
                    .desired_width(280.0),
            );
            let wanted = opened.file_filter.to_lowercase();
            let lines: Vec<&str> = text
                .lines()
                .filter(|line| wanted.is_empty() || line.to_lowercase().contains(&wanted))
                .collect();
            let height = ui.text_style_height(&egui::TextStyle::Monospace);
            egui::ScrollArea::both()
                .id_salt(opened.file)
                .auto_shrink([false, false])
                .show_rows(ui, height, lines.len(), |ui, rows| {
                    for line in lines.get(rows).into_iter().flatten() {
                        ui.add(egui::Label::new(RichText::new(*line).monospace()).extend());
                    }
                });
        });
    }

    /// Draw the window.
    pub fn show(&mut self, ui: &mut egui::Ui) {
        self.receive(&ui.ctx().clone());
        egui::Panel::top("bar").show(ui, |ui| {
            ui.add_space(4.0);
            self.bar(ui);
            ui.add_space(4.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if self.opened.is_none() {
                return self.welcome(ui);
            }
            match self.page {
                Page::Findings => self.findings(ui),
                Page::Timeline => self.timeline(ui),
                Page::System => self.system(ui),
                Page::Files => self.files(ui),
            }
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }
}

fn colour(ui: &egui::Ui, severity: Severity) -> Color32 {
    let (dark, day) = match severity {
        Severity::Serious => (
            Color32::from_rgb(0xFF, 0x8C, 0x83),
            Color32::from_rgb(0xA3, 0x34, 0x1A),
        ),
        Severity::Warning => (
            Color32::from_rgb(0xE6, 0xB8, 0x6A),
            Color32::from_rgb(0x7A, 0x52, 0x00),
        ),
        Severity::Note => (
            Color32::from_rgb(0x91, 0xA4, 0xB7),
            Color32::from_rgb(0x4B, 0x5C, 0x67),
        ),
    };
    if ui.visuals().dark_mode { dark } else { day }
}

/// Sizes that suit reading; the colours follow the system.
fn style(ctx: &egui::Context) {
    for (theme, ink) in [
        (egui::Theme::Dark, Color32::from_rgb(0xE4, 0xED, 0xF5)),
        (egui::Theme::Light, Color32::from_rgb(0x0F, 0x17, 0x1D)),
    ] {
        ctx.style_mut_of(theme, |style| {
            style.visuals.widgets.noninteractive.fg_stroke.color = ink;
        });
    }
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.scroll = egui::style::ScrollStyle::solid();
        for (text, size) in [
            (egui::TextStyle::Body, 15.0),
            (egui::TextStyle::Button, 15.0),
            (egui::TextStyle::Monospace, 13.0),
            (egui::TextStyle::Heading, 20.0),
        ] {
            if let Some(font) = style.text_styles.get_mut(&text) {
                font.size = size;
            }
        }
    });
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
