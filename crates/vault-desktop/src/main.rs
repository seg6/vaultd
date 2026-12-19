//! Native desktop client for connecting personal secrets to real searches.

mod app;
mod backend;
mod design;
mod model;
mod views;

use app::*;
use backend::{Backend, Inventory, Snapshot, VisibleItem};
use eframe::egui::{self, Ui};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use vault_prompt::{
    field::PasswordField,
    theme::{self, Palette},
};
use vaultd_proto::{
    Authenticate, AuthenticateKey, Call, Credential, DesktopCall, DesktopPurpose, DesktopSettings,
    Id, KeyPin, Lifetime, LookupCall, Mode, PersonalTarget, StoreState, Unlock,
};

impl eframe::App for Desktop {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.tick(ctx)
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.render(ui)
    }
}

fn main() -> eframe::Result {
    let mut args = std::env::args_os().skip(1);
    let path = match (args.next(), args.next(), args.next()) {
        (None, None, None) => vaultd_proto::default_socket_path(),
        (Some(a), Some(p), None) if a == "--socket" => PathBuf::from(p),
        (Some(a), None, None) if a == "--help" || a == "-h" => {
            println!("Usage: vault-desktop [--socket PATH]");
            return Ok(());
        }
        _ => {
            eprintln!("Usage: vault-desktop [--socket PATH]");
            std::process::exit(2)
        }
    };
    let theme = theme::system_theme();
    vault_prompt::harden();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("vault-desktop")
            .with_title("vaultd")
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/vault-desktop.png"))
                    .map_err(|err| eframe::Error::AppCreation(Box::new(err)))?,
            )
            .with_inner_size([1250., 796.])
            .with_min_inner_size([760., 530.]),
        persist_window: false,
        system_font_fallback: false,
        ..Default::default()
    };
    eframe::run_native(
        "vaultd",
        options,
        Box::new(move |cc| {
            let ctx = &cc.egui_ctx;
            design::install(ctx, theme);
            let backend = Backend::new(path, ctx.clone());
            backend.watch();
            Ok(Box::new(Desktop::new(backend)))
        }),
    )
}

#[cfg(test)]
mod tests;
