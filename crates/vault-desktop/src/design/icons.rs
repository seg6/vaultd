//! The order of the 24 cells matches assets/icons.svg. Render once per context.

use super::tokens::*;
use eframe::egui::{self, Color32, ColorImage, Pos2, Rect, TextureHandle, Ui, Vec2, pos2};
use resvg::{tiny_skia, usvg};
use vaultd_proto::{
    SubjectMatch,
    application::{Application, Source},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Apps,
    Personal,
    Items,
    Requests,
    History,
    Folder,
    Shield,
    Settings,
    Lock,
    Search,
    Filter,
    Plus,
    Key,
    Note,
    Token,
    Edit,
    Share,
    Close,
    Check,
    Denied,
    Info,
    Terminal,
    Device,
    Mail,
}

#[derive(Clone, Copy)]
pub enum Mark<'a> {
    Glyph(Icon),
    App(&'a SubjectMatch),
    Application(&'a Application),
    Logo,
}

impl From<Icon> for Mark<'_> {
    fn from(i: Icon) -> Self {
        Self::Glyph(i)
    }
}

fn svg(data: &[u8], w: u32, h: u32) -> Option<ColorImage> {
    let tree = usvg::Tree::from_data(data, &usvg::Options::default()).ok()?;
    let mut pixmap = tiny_skia::Pixmap::new(w, h)?;
    let scale = tiny_skia::Transform::from_scale(
        w as f32 / tree.size().width(),
        h as f32 / tree.size().height(),
    );
    resvg::render(&tree, scale, &mut pixmap.as_mut());
    Some(ColorImage::from_rgba_premultiplied(
        [w as usize, h as usize],
        pixmap.data(),
    ))
}

fn texture(ui: &Ui, key: &str, load: impl FnOnce() -> Option<ColorImage>) -> Option<TextureHandle> {
    let id = egui::Id::unique(("vault-icons", key));
    if let Some(t) = ui.ctx().data(|d| d.get_temp::<Option<TextureHandle>>(id)) {
        return t;
    }
    let t = load().map(|pixels| {
        ui.ctx().load_texture(
            key,
            pixels,
            egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear)),
        )
    });
    ui.ctx().data_mut(|d| d.insert_temp(id, t.clone()));
    t
}

pub fn icon(ui: &Ui, center: Pos2, i: Icon, size: f32, color: Color32) {
    let idx = i as u8 as f32;
    let atlas = texture(ui, "controls", || {
        svg(include_bytes!("../../assets/icons.svg"), 1728, 72)
    })
    .expect("embedded icons");
    let uv = Rect::from_min_max(pos2(idx / 24., 0.), pos2((idx + 1.) / 24., 1.));
    ui.painter().image(
        atlas.id(),
        Rect::from_center_size(center, Vec2::splat(size)),
        uv,
        color,
    );
}

// Decoration only. Never resolve a credential by its display name or icon.
// Only use system themes, and never an icon path supplied by a caller.
fn app_texture(ui: &Ui, app: &SubjectMatch) -> Option<TextureHandle> {
    match app {
        SubjectMatch::Package { name, .. } => named_texture(
            ui,
            match name.as_str() {
                "github-cli" | "gh" => "github",
                "helium" | "helium-browser-bin" => "helium",
                "visual-studio-code-bin" => "visual-studio-code",
                name => name,
            },
        ),
        SubjectMatch::Sandbox { app_id, .. } => named_texture(ui, app_id),
        _ => None,
    }
}

fn named_texture(ui: &Ui, name: &str) -> Option<TextureHandle> {
    if name.len() > 96
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return None;
    }
    let id = egui::Id::unique(("pkg-icon", name));
    if let Some(texture) = ui.ctx().data(|d| d.get_temp::<Option<TextureHandle>>(id)) {
        return texture;
    }
    // A pending lookup and a missing icon both use the fallback. No file
    // access or SVG parsing on the UI thread for system theme assets.
    let tx = ui.ctx().data_mut(|d| d.get_temp::<IconQueue>(queue_id()))?;
    ui.ctx()
        .data_mut(|d| d.insert_temp(id, None::<TextureHandle>));
    if tx.try_send((ui.ctx().clone(), id, name.into())).is_err() {
        ui.ctx().data_mut(|d| d.remove::<Option<TextureHandle>>(id));
    }
    None
}

type IconQueue = std::sync::mpsc::SyncSender<(egui::Context, egui::Id, String)>;
fn queue_id() -> egui::Id {
    egui::Id::unique("package-icon-queue")
}

pub(super) fn install_icons(ctx: &egui::Context) {
    let (tx, rx) = std::sync::mpsc::sync_channel::<(egui::Context, egui::Id, String)>(32);
    let worker = std::thread::Builder::new()
        .name("vault-package-icons".into())
        .spawn(move || {
            for (ctx, id, name) in rx {
                let icon = load_package(&name).map(|pixels| {
                    ctx.load_texture(format!("pkg/{name}"), pixels, egui::TextureOptions::LINEAR)
                });
                ctx.data_mut(|d| d.insert_temp(id, icon));
                ctx.request_repaint();
            }
        });
    if worker.is_ok() {
        ctx.data_mut(|d| d.insert_temp(queue_id(), tx));
    }
}

fn load_package(name: &str) -> Option<ColorImage> {
    use std::io::Read;
    for theme in ["hicolor/scalable", "Papirus/64x64", "Adwaita/scalable"] {
        let path = format!("/usr/share/icons/{theme}/apps/{name}.svg");
        let mut data = Vec::new();
        if let Ok(file) = std::fs::File::open(path)
            && file.metadata().is_ok_and(|m| m.is_file())
            && file.take(1024 * 1024).read_to_end(&mut data).is_ok()
            && data.len() < 1024 * 1024
            && let Some(im) = svg(&data, 128, 128)
        {
            return Some(im);
        }
    }
    None
}

pub fn mark(ui: &Ui, center: Pos2, mark: Mark<'_>, size: f32) {
    let p = colors(ui);
    let rect = Rect::from_center_size(center, Vec2::splat(size));
    let glyph = match mark {
        Mark::Glyph(i) => i,
        Mark::App(_) | Mark::Application(_) | Mark::Logo => {
            let t = match mark {
                Mark::App(app) => app_texture(ui, app),
                Mark::Application(app) => match (&app.client, app.source) {
                    (Some(id), Source::Portal) => named_texture(ui, id),
                    (Some(_), _) => None,
                    _ => app_texture(ui, &app.holder),
                },
                _ => texture(ui, "logo", || {
                    svg(include_bytes!("../../assets/vault-desktop.svg"), 128, 128)
                }),
            };
            if let Some(t) = t {
                ui.painter().image(
                    t.id(),
                    rect,
                    Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
                    Color32::WHITE,
                );
                return;
            }
            Icon::Device
        }
    };
    let (ink, round) = match glyph {
        Icon::Key => (p.gold, false),
        Icon::Note => (p.green, false),
        Icon::Check => (p.green, true),
        Icon::Denied => (p.red, true),
        Icon::History => (p.sub, true),
        Icon::Terminal => (Color32::from_rgb(176, 144, 250), false),
        _ => (p.accent, false),
    };
    ui.painter().rect_filled(
        rect,
        if round { size / 2. } else { size / 4. },
        ink.gamma_multiply(0.11),
    );
    icon(ui, center, glyph, size * 0.55, ink);
}
