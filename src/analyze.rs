// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

//! What the bundle says: the facts about the system, the devices, the sessions and the
//! findings, the most important ones first.

use std::collections::HashMap;
use std::fmt::Write as _;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

use crate::bundle::{Bundle, Event, Level, status};
use crate::lang::Lang;

const MIB: u64 = 1024 * 1024;
/// The daemon notes its load every ten minutes. A longer silence means that it did not run.
const SILENCE: SignedDuration = SignedDuration::from_mins(25);

/// How much a finding matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Serious,
    Warning,
    Note,
}

/// Something that stands out in a bundle.
#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    /// The words of the bundle, and what they mean.
    pub detail: String,
    pub count: u32,
    pub first: Option<Timestamp>,
    pub last: Option<Timestamp>,
    /// The file with more about it.
    pub file: Option<String>,
}

/// A device slot.
#[derive(Clone, Debug)]
pub struct Device {
    pub kind: String,
    pub name: String,
    pub backend: String,
    pub driver: String,
    pub connected: bool,
}

/// The result for one bundle.
pub struct Analysis {
    pub zone: TimeZone,
    pub facts: Vec<(String, String)>,
    pub devices: Vec<Device>,
    pub sessions: Vec<String>,
    pub findings: Vec<Finding>,
}

impl Analysis {
    /// A time at the place of the daemon.
    #[must_use]
    pub fn time(&self, at: Timestamp) -> String {
        at.to_zoned_datetime(self.zone.clone())
            .strftime("%Y-%m-%d %H:%M:%S")
            .to_string()
    }
}

/// Look through a bundle.
#[must_use]
pub fn analyze(bundle: &Bundle, lang: Lang) -> Analysis {
    let summary = bundle.json("summary.json");
    let zone = summary["time"]["timeZone"]
        .as_str()
        .and_then(|name| TimeZone::get(name).ok())
        .unwrap_or(TimeZone::UTC);
    let mut look = Look {
        lang,
        findings: Vec::new(),
        known: HashMap::new(),
    };
    look.crashes(bundle);
    look.runs(&bundle.events);
    look.events(&bundle.events);
    look.load(&bundle.events);
    look.space(&summary);
    look.update(&bundle.json("updates.json"));
    let devices = look.devices(&bundle.json("equipment.json"));
    if !bundle.events.iter().any(|event| event.activity) {
        look.add(
            "",
            Severity::Note,
            lang.pick("Kein Ablaufprotokoll", "No activity log"),
            lang.pick(
                "Das Paket stammt aus einer Version vor 0.2.42. Es enthält nur das Log von Ferrosky.",
                "The bundle is from a version before 0.2.42. It has only the log of Ferrosky.",
            ),
            None,
        );
    }
    if summary["simulator"] == true {
        look.add(
            "",
            Severity::Note,
            lang.pick("Simulierte Geräte", "Simulated devices"),
            lang.pick(
                "Ferrosky lief mit dem Simulator, nicht nur mit echten Geräten.",
                "Ferrosky ran with the simulator, not only with real devices.",
            ),
            None,
        );
    }
    let mut findings = look.findings;
    findings.sort_by_key(|finding| (finding.severity, finding.first));
    let mut analysis = Analysis {
        zone,
        facts: facts(bundle, &summary, lang),
        devices,
        sessions: Vec::new(),
        findings,
    };
    analysis.sessions = sessions(bundle, &analysis, lang);
    analysis
}

struct Look {
    lang: Lang,
    findings: Vec<Finding>,
    /// Findings by their cause.
    known: HashMap<String, usize>,
}

impl Look {
    /// Add a finding, or count it when `cause` is known already.
    fn add(
        &mut self,
        cause: &str,
        severity: Severity,
        title: &str,
        detail: &str,
        at: Option<Timestamp>,
    ) {
        self.add_times(cause, severity, title, detail, at, 1);
    }

    fn add_times(
        &mut self,
        cause: &str,
        severity: Severity,
        title: &str,
        detail: &str,
        at: Option<Timestamp>,
        times: u32,
    ) {
        if !cause.is_empty()
            && let Some(finding) = self
                .known
                .get(cause)
                .and_then(|index| self.findings.get_mut(*index))
        {
            // The containers around a failed step report the same error once more.
            if finding.title == title {
                finding.count += times;
            }
            finding.last = finding.last.max(at);
            return;
        }
        if !cause.is_empty() {
            self.known.insert(cause.to_owned(), self.findings.len());
        }
        self.findings.push(Finding {
            severity,
            title: title.to_owned(),
            detail: detail.to_owned(),
            count: times,
            first: at,
            last: at,
            file: None,
        });
    }

    fn crashes(&mut self, bundle: &Bundle) {
        for (folder, title) in [
            (
                "crash/",
                self.lang
                    .pick("Ferrosky ist abgestürzt", "Ferrosky crashed"),
            ),
            (
                "crash-desktop-app/",
                self.lang
                    .pick("Die Desktop-App ist abgestürzt", "The desktop app crashed"),
            ),
        ] {
            for (name, text) in bundle.folder(folder) {
                let field = |key: &str| {
                    text.lines()
                        .find_map(|line| line.strip_prefix(key))
                        .unwrap_or_default()
                        .trim()
                };
                let detail = format!("{}\n{}", field("message:"), field("location:"));
                let at = field("time (UTC):").parse().ok();
                self.add(
                    &format!("{folder}{detail}"),
                    Severity::Serious,
                    title,
                    &detail,
                    at,
                );
                if let Some(finding) = self.findings.last_mut().filter(|f| f.detail == detail) {
                    finding.file = Some(name.to_owned());
                }
            }
        }
    }

    /// Starts without an end before, silences and a clock that was set.
    fn runs(&mut self, events: &[Event]) {
        let mut before: Option<&Event> = None;
        for event in events.iter().filter(|event| event.activity) {
            let start = event.topic == "daemon" && event.text.starts_with("started:");
            if let Some(last) = before {
                let gap = event.at.duration_since(last.at);
                let ended = last.topic == "daemon" && last.text == "stopping";
                if start && !ended {
                    self.add(
                        "start",
                        Severity::Serious,
                        self.lang.pick(
                            "Ferrosky endete, ohne sich zu beenden",
                            "Ferrosky ended without shutting down",
                        ),
                        &format!(
                            "{}\n{}: {} {}",
                            self.lang.pick(
                                "Absturz, Stromausfall oder von außen beendet.",
                                "A crash, a power cut, or stopped from outside.",
                            ),
                            self.lang.pick("Letzte Zeile davor", "The last line before"),
                            last.topic,
                            last.text
                        ),
                        Some(last.at),
                    );
                } else if !start && gap > SILENCE {
                    self.add(
                        "silence",
                        Severity::Warning,
                        self.lang.pick(
                            "Ferrosky stand still oder die Uhr sprang vor",
                            "Ferrosky stood still or the clock jumped ahead",
                        ),
                        &format!(
                            "{} {} min. {}",
                            self.lang.pick("Keine Zeile für", "No line for"),
                            gap.as_mins(),
                            self.lang.pick(
                                "War der Rechner im Ruhezustand?",
                                "Was the computer asleep?",
                            )
                        ),
                        Some(last.at),
                    );
                }
            }
            before = Some(event);
        }
    }

    fn events(&mut self, events: &[Event]) {
        for event in events.iter().filter(|event| event.level > Level::Info) {
            let (title, detail) = self.words(event);
            let severity = match (event.level, event.activity) {
                (Level::Error, _) => Severity::Serious,
                // A refused request is mostly a click at the wrong moment.
                (_, true) if event.topic == "request" => Severity::Note,
                _ => Severity::Warning,
            };
            let cause = if detail.is_empty() {
                plain(&title)
            } else {
                plain(&detail)
            };
            self.add_times(
                &cause,
                severity,
                &title,
                &detail,
                Some(event.at),
                event.times,
            );
        }
    }

    /// Title and detail of a line that reports a problem.
    fn words(&self, event: &Event) -> (String, String) {
        let lang = self.lang;
        let text = without_id(&event.text);
        let two = |title: &str, detail: &str| (title.to_owned(), detail.trim().to_owned());
        if !event.activity {
            let title = format!(
                "{} {}",
                if event.level == Level::Error {
                    lang.pick("Fehler in", "Error in")
                } else {
                    lang.pick("Warnung von", "Warning from")
                },
                event.topic
            );
            return two(&title, &text);
        }
        match event.topic.as_str() {
            "job" => {
                let (job, error) = text.split_once(" FAILED (").unwrap_or((&text, ""));
                let kind = job.split(' ').next().unwrap_or(job);
                let (kind_of, message) = error.split_once("): ").unwrap_or(("", error));
                (
                    format!("{} {kind}", lang.pick("Fehlgeschlagen:", "Failed:")),
                    if kind_of.is_empty() {
                        message.trim().to_owned()
                    } else {
                        format!("{} ({kind_of})", message.trim())
                    },
                )
            }
            "sequence" => {
                let (step, rest) = text.split_once(" Failed").unwrap_or((&text, ""));
                let error = rest.split_once(": ").map_or("", |(_, error)| error);
                two(
                    &format!(
                        "{} {step}",
                        lang.pick("Sequenzschritt scheiterte:", "Sequence step failed:")
                    ),
                    error,
                )
            }
            "request" => {
                let mut parts = text.splitn(3, ' ');
                let (method, path) = (
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                );
                let rest = parts.next().unwrap_or_default();
                let problem = rest.split_once(": ").map_or("", |(_, problem)| problem);
                let title = match status(&text) {
                    Some(code) if code >= 500 => lang.pick(
                        "Ferrosky meldete einen Fehler bei",
                        "Ferrosky reported an error for",
                    ),
                    _ => lang.pick("Abgelehnt:", "Refused:"),
                };
                two(&format!("{title} {method} {path}"), problem)
            }
            "device" if text.starts_with("Faulted") => {
                two(lang.pick("Gerät gestört", "Device fault"), &text)
            }
            "device" => two(lang.pick("Gerät verloren", "Device lost"), &text),
            "image" => two(
                lang.pick("Bild nicht gespeichert", "Picture not saved"),
                &text,
            ),
            "guider" if text.starts_with("StarLost") => {
                two(lang.pick("Leitstern verloren", "Guide star lost"), "")
            }
            "guider" => two(lang.pick("Meldung des Guiders", "Guider alert"), &text),
            "solve" => two(
                lang.pick("Plate Solving scheiterte", "Plate solving failed"),
                &text,
            ),
            _ => two(
                lang.pick("Lücke im Ablaufprotokoll", "Gap in the activity log"),
                &text,
            ),
        }
    }

    /// The load that the daemon notes every ten minutes.
    fn load(&mut self, events: &[Event]) {
        for event in events.iter().filter(|e| e.activity && e.topic == "host") {
            if let Some(free) = number_after(&event.text, "memory free ").filter(|v| *v < 400.0) {
                self.add(
                    "memory",
                    Severity::Warning,
                    self.lang
                        .pick("Wenig Arbeitsspeicher", "Little memory left"),
                    &format!("{free} MiB {}", self.lang.pick("frei", "free")),
                    Some(event.at),
                );
            }
            if let Some(free) = number_after(&event.text, "images free ").filter(|v| *v < 5120.0) {
                self.disk(free, Some(event.at));
            }
            if let Some(hot) = number_after(&event.text, "hottest sensor ").filter(|v| *v >= 80.0) {
                self.add(
                    "heat",
                    Severity::Warning,
                    self.lang
                        .pick("Der Rechner wird heiß", "The computer gets hot"),
                    &format!(
                        "{hot} °C. {}",
                        self.lang.pick(
                            "Ein Raspberry Pi drosselt ab 80 °C.",
                            "A Raspberry Pi slows down from 80 °C."
                        )
                    ),
                    Some(event.at),
                );
            }
        }
    }

    fn disk(&mut self, free_mib: f64, at: Option<Timestamp>) {
        self.add(
            "disk",
            if free_mib < 1024.0 {
                Severity::Serious
            } else {
                Severity::Warning
            },
            self.lang
                .pick("Wenig Platz für Bilder", "Little space for pictures"),
            &format!("{free_mib:.0} MiB {}", self.lang.pick("frei", "free")),
            at,
        );
    }

    fn space(&mut self, summary: &Value) {
        if let Some(free) = summary["process"]["images"]["availableBytes"].as_u64() {
            let free = free / MIB;
            if free < 5120 && !self.known.contains_key("disk") {
                #[expect(clippy::cast_precision_loss, reason = "below 5120")]
                self.disk(free as f64, None);
            }
        }
    }

    fn update(&mut self, updates: &Value) {
        let last = &updates["last"];
        let outcome = last["outcome"].as_str().unwrap_or("installed");
        if outcome == "installed" {
            return;
        }
        let word = |key: &str| last[key].as_str().unwrap_or_default().to_owned();
        self.add(
            "update",
            Severity::Warning,
            &format!(
                "{} {}",
                if outcome == "wentBack" {
                    self.lang
                        .pick("Update zurückgenommen:", "Update taken back:")
                } else {
                    self.lang.pick("Update fehlgeschlagen:", "Update failed:")
                },
                word("version")
            ),
            format!("{} {}", word("reason"), word("message")).trim(),
            word("at").parse().ok(),
        );
    }

    fn devices(&mut self, equipment: &Value) -> Vec<Device> {
        let mut devices = Vec::new();
        for slot in equipment["slots"].as_array().into_iter().flatten() {
            let open = &slot["open"];
            if !open.is_object() {
                continue;
            }
            let of = |key: &str| {
                open["descriptor"][key]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            };
            let device = Device {
                kind: slot["kind"].as_str().unwrap_or_default().to_owned(),
                name: of("name"),
                backend: of("backend"),
                driver: format!("{} {}", of("driverInfo"), of("driverVersion")),
                connected: open["connected"] == true,
            };
            if open["faulted"] == true {
                self.add(
                    "",
                    Severity::Serious,
                    self.lang.pick(
                        "Gerät beim Erstellen des Pakets gestört",
                        "Device at fault when the bundle was made",
                    ),
                    &format!("{}: {}", device.kind, device.name),
                    None,
                );
            }
            devices.push(device);
        }
        devices
    }
}

fn facts(bundle: &Bundle, summary: &Value, lang: Lang) -> Vec<(String, String)> {
    let word = |value: &Value| match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let gib = |value: &Value| {
        value
            .as_u64()
            .map_or_else(|| "?".into(), |bytes| format!("{} MiB", bytes / MIB))
    };
    let updates = bundle.json("updates.json");
    let of = lang.pick("frei von", "free of");
    let hours = |value: &Value| {
        value
            .as_f64()
            .map_or_else(|| "?".into(), |s| format!("{:.1} h", s / 3600.0))
    };
    let mut facts = vec![
        ("Ferrosky", word(&summary["version"])),
        (
            "System",
            format!(
                "{} ({})",
                word(&summary["osVersion"]),
                word(&summary["arch"])
            ),
        ),
        (
            lang.pick("Installiert als", "Installed as"),
            word(&updates["method"]),
        ),
        (
            lang.pick("Arbeitsspeicher", "Memory"),
            format!(
                "{} {of} {}",
                gib(&summary["memory"]["availableBytes"]),
                gib(&summary["memory"]["totalBytes"])
            ),
        ),
        (
            lang.pick("Platz für Bilder", "Space for pictures"),
            format!(
                "{} {of} {}",
                gib(&summary["process"]["images"]["availableBytes"]),
                gib(&summary["process"]["images"]["totalBytes"])
            ),
        ),
        (
            lang.pick("Ferrosky lief", "Ferrosky ran for"),
            hours(&summary["daemonUptimeS"]),
        ),
        (
            lang.pick("Rechner lief", "Computer ran for"),
            hours(&summary["hostUptimeS"]),
        ),
        (
            lang.pick("Erstellt", "Created"),
            word(&summary["time"]["local"]),
        ),
    ];
    facts.retain(|(_, value)| !value.is_empty() && !value.starts_with('?'));
    facts
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// One line for each session report, the oldest first.
fn sessions(bundle: &Bundle, analysis: &Analysis, lang: Lang) -> Vec<String> {
    let mut reports: Vec<(Option<Timestamp>, String)> = bundle
        .folder("reports/")
        .into_iter()
        .filter_map(|(_, text)| serde_json::from_str::<Value>(text).ok())
        .map(|report| {
            let at = |key: &str| report[key].as_str().and_then(|at| at.parse().ok());
            let time = |key: &str| at(key).map_or_else(|| "?".into(), |at| analysis.time(at));
            let count = |value: &Value| value.as_u64().unwrap_or(0);
            let mut line = format!(
                "{} - {}: {} {}",
                time("openedAt"),
                time("closedAt"),
                count(&report["totals"]["images"]),
                lang.pick("Bilder", "pictures"),
            );
            for (key, words) in [
                (
                    "jobFailures",
                    lang.pick("Aufträge gescheitert", "failed jobs"),
                ),
                ("saveFailures", lang.pick("nicht gespeichert", "not saved")),
                ("devicesLost", lang.pick("Geräte verloren", "lost devices")),
                ("unsafeEvents", lang.pick("mal unsicher", "times unsafe")),
            ] {
                let number = count(&report["safety"][key]);
                if number > 0 {
                    let _ = write!(line, ", {number} {words}");
                }
            }
            if let Some(error) = report["sequenceError"].as_str() {
                let _ = write!(line, ", {error}");
            }
            (at("openedAt"), line)
        })
        .collect();
    reports.sort();
    reports.into_iter().map(|(_, line)| line).collect()
}

/// The number right after `label`.
fn number_after(text: &str, label: &str) -> Option<f64> {
    let rest = text.split_once(label)?.1;
    rest.split(' ').next()?.parse().ok()
}

/// The text without the id in brackets at its end or before the error.
fn without_id(text: &str) -> String {
    match (text.rfind(" ["), text.rfind(']')) {
        (Some(from), Some(to)) if from < to && is_id(&text[from + 2..to]) => {
            format!("{}{}", &text[..from], &text[to + 1..])
        }
        _ => text.to_owned(),
    }
}

/// The id of a job, step or picture in a line.
#[must_use]
pub fn id_of(text: &str) -> Option<&str> {
    text.split(['[', ']']).find(|part| is_id(part))
}

fn is_id(text: &str) -> bool {
    text.len() == 36 && text.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// The text without numbers: lines that differ only in them have one cause.
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('#') {
            out.push('#');
        }
    }
    out
}
