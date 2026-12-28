// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

//! The result as Markdown text, for the console, an issue or an AI program.

use std::fmt::Write as _;

use crate::analyze::{Analysis, Finding, Severity};
use crate::bundle::{Bundle, Level};
use crate::lang::Lang;

/// Most lines of the timeline in a report.
const MAX_LINES: usize = 60;

/// The name of a severity.
#[must_use]
pub fn severity(severity: Severity, lang: Lang) -> &'static str {
    match severity {
        Severity::Serious => lang.pick("Ernst", "Serious"),
        Severity::Warning => lang.pick("Warnung", "Warning"),
        Severity::Note => lang.pick("Hinweis", "Note"),
    }
}

/// When a finding happened and how often.
#[must_use]
pub fn when(analysis: &Analysis, finding: &Finding, lang: Lang) -> String {
    let mut text = match (finding.first, finding.last) {
        (Some(first), Some(last)) if last.duration_since(first).as_secs() > 0 => {
            format!("{} - {}", analysis.time(first), analysis.time(last))
        }
        (Some(first), _) => analysis.time(first),
        _ => String::new(),
    };
    if finding.count > 1 {
        let _ = write!(text, ", {} {}", finding.count, lang.pick("mal", "times"));
    }
    text
}

/// The whole report.
#[must_use]
pub fn markdown(bundle: &Bundle, analysis: &Analysis, lang: Lang) -> String {
    let mut out = format!("# {}\n\n", bundle.name);
    for (name, value) in &analysis.facts {
        let _ = writeln!(out, "- {name}: {value}");
    }
    let _ = writeln!(out, "\n## {}\n", lang.pick("Befunde", "Findings"));
    if analysis.findings.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            lang.pick("Nichts Auffälliges gefunden.", "Nothing stands out.")
        );
    }
    for finding in &analysis.findings {
        let _ = writeln!(
            out,
            "- **{}: {}** {}",
            severity(finding.severity, lang),
            finding.title,
            when(analysis, finding, lang)
        );
        for line in finding.detail.lines().filter(|line| !line.is_empty()) {
            let _ = writeln!(out, "  {line}");
        }
    }
    if !analysis.devices.is_empty() {
        let _ = writeln!(out, "\n## {}\n", lang.pick("Geräte", "Devices"));
        for device in &analysis.devices {
            let _ = writeln!(
                out,
                "- {}: {} ({}, {}){}",
                device.kind,
                device.name,
                device.backend,
                device.driver.trim(),
                if device.connected {
                    ""
                } else {
                    lang.pick(", nicht verbunden", ", not connected")
                }
            );
        }
    }
    if !analysis.sessions.is_empty() {
        let _ = writeln!(out, "\n## {}\n", lang.pick("Sitzungen", "Sessions"));
        for session in &analysis.sessions {
            let _ = writeln!(out, "- {session}");
        }
    }
    let problems: Vec<_> = bundle
        .events
        .iter()
        .filter(|event| event.level > Level::Info)
        .collect();
    if !problems.is_empty() {
        let _ = writeln!(
            out,
            "\n## {}\n\n```text",
            lang.pick("Letzte Meldungen", "Last messages")
        );
        for event in problems
            .iter()
            .skip(problems.len().saturating_sub(MAX_LINES))
        {
            let _ = writeln!(
                out,
                "{} {} {}",
                analysis.time(event.at),
                event.topic,
                event.text
            );
        }
        let _ = writeln!(out, "```");
    }
    out
}
