// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Christian Wöhrle and the Ferrosky contributors

//! Reads a Ferrosky diagnostics bundle and shows what went wrong and when.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analyze;
mod app;
mod bundle;
mod lang;
mod report;

use std::path::Path;

use eframe::egui;

use crate::bundle::Bundle;
use crate::lang::Lang;

const USAGE: &str = "ferrosky-diagnose [BUNDLE.zip]          open the window
ferrosky-diagnose --text BUNDLE.zip     print the report as Markdown";

fn main() -> anyhow::Result<()> {
    let lang = Lang::detect();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<&Path> = args.iter().map(Path::new).collect();
    let path = match args[..] {
        [flag, path] if flag == Path::new("--text") => {
            let bundle = Bundle::open(path)?;
            let analysis = analyze::analyze(&bundle, lang);
            print!("{}", report::markdown(&bundle, &analysis, lang));
            return Ok(());
        }
        [] => None,
        [path] if !path.to_string_lossy().starts_with('-') => Some(path.to_owned()),
        _ => {
            println!("{USAGE}");
            return Ok(());
        }
    };
    let icon = image::load_from_memory(include_bytes!("../assets/icon.png"))?.into_rgba8();
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 760.0])
            .with_min_inner_size([640.0, 420.0])
            .with_drag_and_drop(true)
            .with_icon(egui::IconData {
                width: icon.width(),
                height: icon.height(),
                rgba: icon.into_raw(),
            }),
        ..eframe::NativeOptions::default()
    };
    eframe::run_native(
        "Ferrosky Diagnose",
        options,
        Box::new(move |creation| {
            Ok(Box::new(app::App::new(
                &creation.egui_ctx,
                path.as_deref(),
                lang,
            )))
        }),
    )?;
    Ok(())
}
