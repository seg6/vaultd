//! Colours, sizes and fonts.

use eframe::egui::{self, Color32, FontFamily, FontId, RichText, TextStyle};
use fontique::{
    Attributes, Collection, CollectionOptions, FontStyle, FontWeight, FontWidth, GenericFamily,
    QueryFamily, QueryFont, QueryStatus, SourceCache, SourceCacheOptions,
};

pub const WIDTH: f32 = 420.0;
pub const MARGIN: f32 = 26.0;
pub const RADIUS: u8 = 9;
pub const CONTROL_HEIGHT: f32 = 40.0;

pub const TITLE: f32 = 19.0;
pub const BODY: f32 = 14.5;
pub const SMALL: f32 = 12.5;

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    /// Raised surfaces: the item list, the secondary button.
    pub card: Color32,
    pub card_hover: Color32,
    pub border: Color32,
    /// Sunken surfaces: the password field, the track of the lifetime choice.
    pub well: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub on_accent: Color32,
    pub error: Color32,
    pub caution: Color32,
    pub caution_bg: Color32,
}

impl Palette {
    pub fn of(ui: &egui::Ui) -> Palette {
        if ui.visuals().dark_mode { DARK } else { LIGHT }
    }
}

const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x1a, 0x1c, 0x20),
    card: Color32::from_rgb(0x24, 0x27, 0x2c),
    card_hover: Color32::from_rgb(0x2d, 0x31, 0x37),
    border: Color32::from_rgb(0x34, 0x38, 0x40),
    well: Color32::from_rgb(0x12, 0x14, 0x17),
    text: Color32::from_rgb(0xf1, 0xf3, 0xf5),
    muted: Color32::from_rgb(0x9a, 0xa1, 0xac),
    faint: Color32::from_rgb(0x6b, 0x72, 0x7d),
    accent: Color32::from_rgb(0x3d, 0x84, 0xf7),
    accent_hover: Color32::from_rgb(0x5a, 0x98, 0xfa),
    on_accent: Color32::WHITE,
    error: Color32::from_rgb(0xf8, 0x7c, 0x7c),
    caution: Color32::from_rgb(0xf2, 0xc0, 0x5c),
    caution_bg: Color32::from_rgb(0x33, 0x2b, 0x18),
};

const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xfb, 0xfb, 0xfc),
    card: Color32::from_rgb(0xf1, 0xf2, 0xf4),
    card_hover: Color32::from_rgb(0xe7, 0xe9, 0xed),
    border: Color32::from_rgb(0xd9, 0xdc, 0xe2),
    well: Color32::WHITE,
    text: Color32::from_rgb(0x1a, 0x1c, 0x20),
    muted: Color32::from_rgb(0x5b, 0x62, 0x6e),
    faint: Color32::from_rgb(0x8c, 0x93, 0x9e),
    accent: Color32::from_rgb(0x1f, 0x6f, 0xeb),
    accent_hover: Color32::from_rgb(0x1a, 0x5f, 0xcc),
    on_accent: Color32::WHITE,
    error: Color32::from_rgb(0xc9, 0x2a, 0x2a),
    caution: Color32::from_rgb(0x8a, 0x5a, 0x00),
    caution_bg: Color32::from_rgb(0xfd, 0xf1, 0xd4),
};

/// How heavier text is obtained from the fonts that were found.
#[derive(Clone, Copy)]
pub enum Strong {
    /// The interface font is variable: ask for a heavier weight.
    Axis,
    /// A separate semibold face was installed under [`SEMIBOLD`].
    Face,
    /// Nothing heavier is available; strong text only differs in colour.
    Plain,
}

const SEMIBOLD: &str = "semibold";

impl Strong {
    pub fn text(self, text: impl Into<String>, size: f32) -> RichText {
        let text = RichText::new(text).size(size);
        match self {
            Strong::Axis => text.variation("wght", 600.0),
            Strong::Face => text.family(FontFamily::Name(SEMIBOLD.into())),
            Strong::Plain => text,
        }
    }

    pub fn font(self, size: f32) -> FontId {
        match self {
            Strong::Face => FontId::new(size, FontFamily::Name(SEMIBOLD.into())),
            Strong::Axis | Strong::Plain => FontId::proportional(size),
        }
    }
}

/// The fonts the prompt is set in, found once and installed in every egui
/// context that draws or measures it.
pub struct Fonts {
    pub strong: Strong,
    inserts: Vec<egui::epaint::text::FontInsert>,
    fallback: std::sync::Arc<egui_system_font_provider::SystemFontProvider>,
    theme: Option<egui::Theme>,
}

impl Fonts {
    /// Finds the desktop's interface font, so the prompt reads like the rest
    /// of the user's system instead of like a toolkit demo. Scripts that
    /// font lacks come from whatever else the system has.
    pub fn find(theme: Option<egui::Theme>) -> Fonts {
        let (strong, inserts) = system_font().unwrap_or((Strong::Plain, Vec::new()));
        Fonts {
            strong,
            inserts,
            fallback: std::sync::Arc::new(egui_system_font_provider::SystemFontProvider::new()),
            theme,
        }
    }

    /// Applies fonts, sizes and the theme to a context.
    pub fn install(&self, ctx: &egui::Context) {
        // Dark when the desktop states no preference or cannot be asked.
        ctx.set_theme(self.theme.unwrap_or(egui::Theme::Dark));
        ctx.all_styles_mut(|style| {
            for (text_style, size) in [
                (TextStyle::Heading, TITLE),
                (TextStyle::Body, BODY),
                (TextStyle::Button, BODY),
                (TextStyle::Small, SMALL),
            ] {
                style
                    .text_styles
                    .insert(text_style, FontId::proportional(size));
            }
            style
                .text_styles
                .insert(TextStyle::Monospace, FontId::monospace(SMALL));
            style.spacing.item_spacing = egui::vec2(8.0, 0.0);
            style.interaction.selectable_labels = false;
        });
        ctx.add_font_provider(self.fallback.clone());
        for insert in &self.inserts {
            ctx.add_font(insert.clone());
        }
    }
}

/// How long the prompt waits to learn the colour scheme before settling on
/// dark. A portal that has to be started first will usually miss this.
const THEME_WAIT: std::time::Duration = std::time::Duration::from_millis(120);

/// Asks for light or dark: `VAULT_PROMPT_THEME` if set, else the desktop's
/// settings portal. `None` when neither says, or the portal is slow.
///
/// This has to come before the process makes itself undumpable: that
/// leaves its `/proc` entry to root, and the portal, which reads it to
/// learn who is asking, then refuses to answer.
pub fn system_theme() -> Option<egui::Theme> {
    match std::env::var("VAULT_PROMPT_THEME").as_deref() {
        Ok("light") => Some(egui::Theme::Light),
        Ok("dark") => Some(egui::Theme::Dark),
        _ => {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(portal_theme());
            });
            rx.recv_timeout(THEME_WAIT).ok().flatten()
        }
    }
}

fn portal_theme() -> Option<egui::Theme> {
    use zbus::zvariant::{OwnedValue, Value};

    let bus = zbus::blocking::Connection::session().ok()?;
    let read = |method: &str| -> Option<OwnedValue> {
        bus.call_method(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Settings"),
            method,
            &("org.freedesktop.appearance", "color-scheme"),
        )
        .ok()?
        .body()
        .deserialize()
        .ok()
    };
    // `Read` is the older call and wraps its answer in a second variant.
    let value = read("ReadOne").or_else(|| read("Read"))?;
    let mut value: &Value<'_> = &value;
    while let Value::Value(inner) = value {
        value = inner;
    }
    match value {
        Value::U32(1) => Some(egui::Theme::Dark),
        Value::U32(2) => Some(egui::Theme::Light),
        _ => None,
    }
}

fn system_font() -> Option<(Strong, Vec<egui::epaint::text::FontInsert>)> {
    use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};

    let mut collection = Collection::new(CollectionOptions {
        shared: false,
        system_fonts: true,
    });
    let mut cache = SourceCache::new(SourceCacheOptions::default());
    let mut find = |weight: FontWeight| -> Option<QueryFont> {
        let mut query = collection.query(&mut cache);
        query.set_families([
            QueryFamily::Generic(GenericFamily::SystemUi),
            QueryFamily::Generic(GenericFamily::SansSerif),
        ]);
        query.set_attributes(Attributes::new(
            FontWidth::NORMAL,
            FontStyle::Normal,
            weight,
        ));
        let mut found = None;
        query.matches_with(|font| {
            let latin = font
                .charmap()
                .and_then(|charmap| charmap.map('a'))
                .is_some_and(|glyph| glyph != 0);
            if latin {
                found = Some(font.clone());
                QueryStatus::Stop
            } else {
                QueryStatus::Continue
            }
        });
        found
    };

    let regular = find(FontWeight::NORMAL)?;
    let heavy = find(FontWeight::SEMI_BOLD);
    let face = |font: QueryFont| {
        let (blob, _) = font.blob.into_raw_parts();
        egui::FontData::from_blob(blob, font.index)
    };

    let same_face = heavy
        .as_ref()
        .is_none_or(|heavy| heavy.family == regular.family && heavy.index == regular.index);
    let data = face(regular);
    let variable = data
        .variation_axes()
        .iter()
        .any(|axis| axis.tag == "wght" && axis.range.max >= 600.0);

    let mut families = vec![InsertFontFamily {
        family: FontFamily::Proportional,
        priority: FontPriority::Highest,
    }];
    let strong = if variable {
        Strong::Axis
    } else if same_face {
        Strong::Plain
    } else {
        // Glyphs the semibold face lacks come from the regular one.
        families.push(InsertFontFamily {
            family: FontFamily::Name(SEMIBOLD.into()),
            priority: FontPriority::Lowest,
        });
        Strong::Face
    };
    let mut inserts = vec![FontInsert {
        name: "interface".to_owned(),
        data,
        families,
    }];
    if let (Strong::Face, Some(heavy)) = (strong, heavy) {
        inserts.push(FontInsert {
            name: "interface-semibold".to_owned(),
            data: face(heavy),
            families: vec![InsertFontFamily {
                family: FontFamily::Name(SEMIBOLD.into()),
                priority: FontPriority::Highest,
            }],
        });
    }
    Some((strong, inserts))
}
