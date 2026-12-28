// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

//! Reading a bundle. It comes from somebody else: nothing is unpacked to the disk, and the
//! number and size of the files are limited.

use std::io::{Cursor, Read as _};
use std::path::Path;

use anyhow::Context as _;
use jiff::Timestamp;
use serde_json::Value;

/// Most bytes read of one file.
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Most bytes read of all files.
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Most files listed.
const MAX_FILES: usize = 2000;

/// How much an entry of the timeline matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// One line of the activity log or of the daemon's log.
#[derive(Clone, Debug)]
pub struct Event {
    pub at: Timestamp,
    /// What it is about: `job`, `device`, `sequence`, ... or the part of the daemon's log.
    pub topic: String,
    pub text: String,
    pub level: Level,
    /// How often the line came in a row.
    pub times: u32,
    /// From the activity log, not from the daemon's log.
    pub activity: bool,
}

/// A file of the bundle.
#[derive(Debug)]
pub struct File {
    pub name: String,
    pub size: u64,
    /// The text; `None` for pictures and other binary files, and beyond the limits.
    pub text: Option<String>,
}

/// A bundle in memory.
#[derive(Debug, Default)]
pub struct Bundle {
    pub name: String,
    pub files: Vec<File>,
    /// All log lines by time.
    pub events: Vec<Event>,
}

impl Bundle {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
        let name = path
            .file_name()
            .map_or_default(|n| n.to_string_lossy().into_owned());
        Self::read(name, &bytes)
    }

    pub fn read(name: String, bytes: &[u8]) -> anyhow::Result<Self> {
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).context("not a zip file")?;
        let mut left = MAX_TOTAL_BYTES;
        let mut files = Vec::new();
        for index in 0..zip.len().min(MAX_FILES) {
            let mut file = zip.by_index(index)?;
            if file.is_dir() {
                continue;
            }
            let name = file.name().context("a file name in the zip")?.into_owned();
            let size = file.size();
            let limit = MAX_FILE_BYTES.min(left);
            let mut data = Vec::new();
            (&mut file).take(limit).read_to_end(&mut data)?;
            left -= data.len() as u64;
            let cut = data.len() as u64 == limit && size > limit;
            let text = if data.contains(&0) || limit == 0 {
                None
            } else {
                let mut text = String::from_utf8_lossy(&data).into_owned();
                if cut {
                    text.push_str("\n[... cut ...]\n");
                }
                Some(text)
            };
            files.push(File { name, size, text });
        }
        let mut bundle = Self {
            name,
            files,
            events: Vec::new(),
        };
        anyhow::ensure!(
            bundle.text("summary.json").is_some(),
            "no summary.json inside: this is not a diagnostics bundle of Ferrosky"
        );
        bundle.events = events(&bundle);
        Ok(bundle)
    }

    /// The text of a file.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.files
            .iter()
            .find(|file| file.name == name)?
            .text
            .as_deref()
    }

    /// A JSON file; `Null` when it is missing or damaged.
    #[must_use]
    pub fn json(&self, name: &str) -> Value {
        self.text(name)
            .and_then(|text| serde_json::from_str(text).ok())
            .unwrap_or_default()
    }

    /// The files of a folder, by name.
    #[must_use]
    pub fn folder(&self, start: &str) -> Vec<(&str, &str)> {
        let mut files: Vec<_> = self
            .files
            .iter()
            .filter(|file| file.name.starts_with(start))
            .filter_map(|file| Some((file.name.as_str(), file.text.as_deref()?)))
            .collect();
        files.sort_unstable_by_key(|(name, _)| *name);
        files
    }
}

/// All log lines of the bundle by time.
fn events(bundle: &Bundle) -> Vec<Event> {
    let mut events = Vec::new();
    let mut daemon = false;
    for (name, text) in bundle.folder("logs/") {
        if name.starts_with("logs/activity.") {
            for line in text.lines() {
                if let Some(times) = repeated(line) {
                    if let Some(last) = events.last_mut().filter(|e: &&mut Event| e.activity) {
                        last.times += times;
                    }
                } else {
                    events.extend(activity_line(line));
                }
            }
        } else if !name.ends_with("ring-buffer.txt") {
            daemon = true;
            events.extend(text.lines().filter_map(log_line));
        }
    }
    // The log in memory repeats the end of the files. It counts only without them.
    if !daemon && let Some(text) = bundle.text("logs/ring-buffer.txt") {
        events.extend(text.lines().filter_map(log_line));
    }
    // Stable: lines of one moment keep their order.
    events.sort_by_key(|event| event.at);
    events
}

/// `<time> log       the last line N more times`
fn repeated(line: &str) -> Option<u32> {
    let (_, rest) = line.split_once(" log ")?;
    rest.trim_start()
        .strip_prefix("the last line ")?
        .strip_suffix(" more times")?
        .parse()
        .ok()
}

/// `<time> <topic> <text>`
fn activity_line(line: &str) -> Option<Event> {
    let (at, rest) = line.split_once(' ')?;
    let (topic, text) = rest.split_once(' ')?;
    let text = text.trim_start().to_owned();
    Some(Event {
        at: at.parse().ok()?,
        level: activity_level(topic, &text),
        topic: topic.to_owned(),
        text,
        times: 1,
        activity: true,
    })
}

fn activity_level(topic: &str, text: &str) -> Level {
    let error = match topic {
        "job" => text.contains(" FAILED ("),
        "request" => status(text).is_some_and(|code| code >= 500),
        "sequence" => text.contains(" Failed, attempt") || text == "run Failed",
        "image" => text.starts_with("saving failed"),
        "device" => {
            text.starts_with("Faulted")
                || text.starts_with("Disconnected") && text.contains("reason: Lost")
        }
        _ => false,
    };
    let warning = match topic {
        "request" => status(text).is_some_and(|code| code >= 400),
        "guider" => text.starts_with("StarLost") || text.starts_with("Alert"),
        "solve" => text.starts_with("failed"),
        "daemon" => text.ends_with("events missed"),
        "log" => text.ends_with("lines left out"),
        _ => false,
    };
    if error {
        Level::Error
    } else if warning {
        Level::Warning
    } else {
        Level::Info
    }
}

/// The status of `<method> <path> <status> by <who>...`.
#[must_use]
pub fn status(text: &str) -> Option<u16> {
    text.split(' ').nth(2)?.parse().ok()
}

/// `<time> <level> <target>: <text>`
fn log_line(line: &str) -> Option<Event> {
    let (at, rest) = line.split_once(' ')?;
    let (level, rest) = rest.trim_start().split_once(' ')?;
    let level = match level {
        "ERROR" => Level::Error,
        "WARN" => Level::Warning,
        "INFO" | "DEBUG" | "TRACE" => Level::Info,
        _ => return None,
    };
    let (target, text) = rest.split_once(": ")?;
    let topic = if target == "ferrosky_indi::server" {
        "indi"
    } else {
        target
    };
    Some(Event {
        at: at.parse().ok()?,
        topic: topic.to_owned(),
        text: text.to_owned(),
        level,
        times: 1,
        activity: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_read() {
        let event = activity_line(
            "2026-12-28T09:31:45.250Z request   POST /imaging/captures 409 by loopback: not-connected: camera is not connected",
        )
        .unwrap();
        assert_eq!(
            (event.topic.as_str(), event.level),
            ("request", Level::Warning)
        );
        assert_eq!(status(&event.text), Some(409));
        assert_eq!(
            repeated("2026-12-28T09:31:45.427Z log       the last line 12 more times"),
            Some(12)
        );
        let event =
            log_line("2026-12-28T09:31:40.579000Z  WARN ferrosky_app::jobs: too slow a=1").unwrap();
        assert_eq!(event.topic, "ferrosky_app::jobs");
        assert_eq!(event.level, Level::Warning);
        assert!(log_line("    at a backtrace: line").is_none());
    }

    #[test]
    fn other_files_are_refused() {
        assert!(Bundle::read("a.zip".into(), b"no zip").is_err());
    }
}
