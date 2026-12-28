// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

use std::io::{Cursor, Write as _};

use eframe::egui;
use egui_kittest::{Harness, kittest::Queryable as _};

use super::App;
use crate::analyze::{Severity, analyze};
use crate::bundle::Bundle;
use crate::lang::Lang;

const ACTIVITY: &str = "\
2027-01-10T18:00:00.000Z daemon    started: Ferrosky 0.2.42 on CachyOS x86_64
2027-01-10T18:00:05.000Z device    Connected { kind: Mount, device_id: \"indi:mount\", name: \"OnStep\" }
2027-01-10T18:01:00.000Z request   POST /imaging/captures 409 by phone: not-connected: camera is not connected
2027-01-10T18:01:01.000Z log       the last line 4 more times
2027-01-10T18:10:00.000Z host      cpu 90 % (Ferrosky 80 %), memory free 210 MiB (Ferrosky 900 MiB), images free 900 MiB, hottest sensor 84.5 °C
2027-01-10T18:11:00.000Z job       plateSolve.center after 3.2 s FAILED (Internal, solver-missing): no solver found [01a2bbfe-596d-7290-8014-cd6052548784]
2027-01-10T18:11:00.001Z sequence  plateSolve.center Failed, attempt 1 [8dd5cbca-fb53-4fd3-9759-eb32e4af0710]: no guide star after 12 s
2027-01-10T18:11:00.002Z sequence  container.root Failed, attempt 1 [f9e2a727-61ce-4542-9486-d6e3763df5ad]: no guide star after 12 s
2027-01-10T18:12:00.000Z device    Disconnected { kind: Mount, device_id: \"indi:mount\", reason: Lost }
2027-01-10T20:00:00.000Z host      cpu 9 % (Ferrosky 2 %), memory free 4000 MiB (Ferrosky 100 MiB), images free 90000 MiB
2027-01-10T20:05:00.000Z daemon    started: Ferrosky 0.2.42 on CachyOS x86_64
2027-01-10T20:06:00.000Z daemon    stopping
2027-01-10T20:07:00.000Z daemon    started: Ferrosky 0.2.42 on CachyOS x86_64
";

fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, text) in files {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn sample() -> Bundle {
    let bytes = zip(&[
        (
            "summary.json",
            r#"{"version":"0.2.42","osVersion":"CachyOS","arch":"x86_64","simulator":false,
            "daemonUptimeS":7200,"hostUptimeS":90000,
            "memory":{"availableBytes":4194304000,"totalBytes":8388608000},
            "time":{"timeZone":"Europe/Berlin","local":"2027-01-10T21:07:00+01:00"}}"#,
        ),
        (
            "updates.json",
            r#"{"method":"pacman","last":{"outcome":"failed","version":"0.2.42","from":"0.2.41",
            "reason":"update-unreachable","message":"connection refused","at":"2027-01-10T17:00:00Z"}}"#,
        ),
        (
            "equipment.json",
            r#"{"slots":[{"kind":"Mount","open":{"connected":true,"faulted":true,
            "descriptor":{"name":"OnStep","backend":"indi","driverInfo":"lx200_OnStep","driverVersion":"1.24"}}},
            {"kind":"Camera","open":null}]}"#,
        ),
        (
            "reports/a.json",
            r#"{"openedAt":"2027-01-10T18:00:00Z","closedAt":"2027-01-10T19:00:00Z",
            "totals":{"images":3},"safety":{"jobFailures":2},"sequenceError":"no guide star"}"#,
        ),
        ("logs/activity.2027-01-10.log", ACTIVITY),
        (
            "logs/ferroskyd.2027-01-10.log",
            "2027-01-10T18:02:00.000000Z  WARN ferrosky_app::usb: device 3 vanished\n\
             2027-01-10T18:03:00.000000Z  WARN ferrosky_app::usb: device 4 vanished\n\
             2027-01-10T18:03:01.000000Z  INFO ferrosky_indi::server: driver says hello\n",
        ),
        (
            "logs/ring-buffer.txt",
            "2027-01-10T18:02:00Z  WARN ferrosky_app::usb: device 3 vanished\n",
        ),
        (
            "crash/panic-20270110-200400-000-1.txt",
            "Ferrosky panic report\ntime (UTC): 2027-01-10T20:04:00Z\nlocation: src/a.rs:1:2\nmessage: boom\n",
        ),
    ]);
    Bundle::read("sample.zip".into(), &bytes).unwrap()
}

#[test]
fn problems_are_found_and_counted() {
    let bundle = sample();
    let analysis = analyze(&bundle, Lang::En);
    let find = |title: &str| {
        analysis
            .findings
            .iter()
            .find(|finding| finding.title.contains(title))
            .unwrap_or_else(|| panic!("{title} in {:#?}", analysis.findings))
    };
    assert_eq!(find("Ferrosky crashed").detail, "boom\nsrc/a.rs:1:2");
    // the second start came without an end before, the third one did not
    assert_eq!(find("without shutting down").count, 1);
    assert_eq!(find("stood still").severity, Severity::Warning);
    let refused = find("Refused: POST /imaging/captures");
    assert_eq!((refused.count, refused.severity), (5, Severity::Note));
    assert!(
        find("Failed: plateSolve.center")
            .detail
            .starts_with("no solver found")
    );
    // the container around the step is not a finding of its own
    assert_eq!(find("Sequence step failed: plateSolve.center").count, 1);
    assert!(
        !analysis
            .findings
            .iter()
            .any(|f| f.title.contains("container.root"))
    );
    assert_eq!(find("Device lost").severity, Severity::Serious);
    assert_eq!(find("at fault").detail, "Mount: OnStep");
    assert_eq!(find("Little memory").detail, "210 MiB free");
    assert_eq!(find("Little space").severity, Severity::Serious);
    assert!(find("gets hot").detail.starts_with("84.5"));
    // lines that differ in a number only are one finding; the log in memory does not count again
    assert_eq!(find("Warning from ferrosky_app::usb").count, 2);
    assert_eq!(
        find("Update failed: 0.2.42").detail,
        "update-unreachable connection refused"
    );
    assert!(
        analysis
            .findings
            .is_sorted_by_key(|finding| finding.severity)
    );
    assert_eq!(analysis.devices.len(), 1);
    assert_eq!(
        analysis.sessions,
        ["2027-01-10 19:00:00 - 2027-01-10 20:00:00: 3 pictures, 2 failed jobs, no guide star"]
    );
    let text = crate::report::markdown(&bundle, &analysis, Lang::De);
    assert!(text.contains("## Befunde"), "{text}");
}

#[test]
fn damaged_and_odd_bundles_do_not_stop_the_program() {
    let bytes = zip(&[
        ("summary.json", "{ broken"),
        ("equipment.json", "[1, 2]"),
        ("updates.json", "{\"last\": 7}"),
        (
            "logs/activity.x.log",
            "\n \n2027 a\nab] [ c\n2027-01-10T18:00:00Z request x\n",
        ),
        ("crash/panic-1.txt", ""),
        ("a.png", "\0\0"),
    ]);
    let bundle = Bundle::read("odd.zip".into(), &bytes).unwrap();
    let analysis = analyze(&bundle, Lang::En);
    let _ = crate::report::markdown(&bundle, &analysis, Lang::En);
    assert!(Bundle::read("b.zip".into(), &zip(&[("a.txt", "x")])).is_err());
}

fn harness(size: [f32; 2], theme: egui::Theme) -> Harness<'static, Option<App>> {
    Harness::builder()
        .with_size(size)
        .with_theme(theme)
        .wgpu()
        .build_ui_state(
            |ui, app: &mut Option<App>| {
                app.get_or_insert_with(|| {
                    let mut app = App::new(ui.ctx(), None, Lang::De);
                    app.show_bundle(sample());
                    app
                })
                .show(ui);
            },
            None,
        )
}

#[test]
fn a_finding_leads_to_its_line() {
    let mut h = harness([1200.0, 760.0], egui::Theme::Dark);
    h.run();
    h.get_all_by_label("Im Ablauf zeigen")
        .next()
        .unwrap()
        .click();
    h.run();
    assert!(h.query_by_label("Nur Probleme").is_some());
    h.get_by_label("Nur Probleme").click();
    h.run();
    let shown = h
        .state()
        .as_ref()
        .unwrap()
        .opened
        .as_ref()
        .unwrap()
        .shown
        .len();
    assert_eq!(shown, 7);
}

#[test]
fn a_far_line_is_on_the_screen_after_the_jump() {
    let mut log = String::new();
    for n in 0..5000 {
        let (h, m, s) = (10 + n / 3600, n / 60 % 60, n % 60);
        let text = if n == 4000 {
            "job       focus.run after 1.0 s FAILED (Internal): no stars"
        } else {
            "polar     nothing"
        };
        let _ = std::fmt::Write::write_fmt(
            &mut log,
            format_args!("2027-01-10T{h:02}:{m:02}:{s:02}.000Z {text} {n}\n"),
        );
    }
    let bytes = zip(&[
        ("summary.json", "{}"),
        ("logs/activity.2027-01-10.log", &log),
    ]);
    let mut h = harness([1200.0, 760.0], egui::Theme::Dark);
    h.run();
    let bundle = Bundle::read("long.zip".into(), &bytes).unwrap();
    h.state_mut().as_mut().unwrap().show_bundle(bundle);
    h.run();
    h.get_by_label("Im Ablauf zeigen").click();
    h.run();
    let row = h
        .get_all_by_label_contains("no stars 4000")
        .map(|node| node.rect())
        .min_by(|a, b| a.top().total_cmp(&b.top()))
        .unwrap();
    assert!((100.0..400.0).contains(&row.top()), "{row:?}");
}

/// `SHOTS=<folder> cargo test pictures` draws every page.
#[test]
fn pictures() {
    let Some(folder) = std::env::var_os("SHOTS").map(std::path::PathBuf::from) else {
        return;
    };
    for (name, size, theme) in [
        ("wide-dark", [1200.0, 760.0], egui::Theme::Dark),
        ("small-light", [640.0, 420.0], egui::Theme::Light),
    ] {
        let mut h = harness(size, theme);
        for page in ["Befunde", "Ablauf", "System", "Dateien"] {
            h.run();
            h.get_by_label(page).click();
            h.run();
            let picture = h.render().unwrap();
            picture
                .save(folder.join(format!("{page}-{name}.png")))
                .unwrap();
        }
    }
}
