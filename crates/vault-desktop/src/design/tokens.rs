//! Palette and geometry from the desktop design, in logical points.

use eframe::egui::{Color32, Ui};
pub const NAV_HEIGHT: f32 = 39.;
pub const NAV_GAP: f32 = 4.;
pub const TOOL_HEIGHT: f32 = 35.;
pub const FIELD_HEIGHT: f32 = 39.;
pub const HEADER_HEIGHT: f32 = 74.;
pub const ENTRY_HEIGHT: f32 = 65.;
pub const SCROLL_GUTTER: i8 = 14;
pub const SCROLL_INSET: f32 = 3.;
pub const SCROLL_WIDTH: f32 = 9.;
pub const FORM_WIDTH: f32 = 490.;
pub const FLOW_WIDTH: f32 = 526.;
pub const RADIUS: u8 = 8;
pub const CAPTION: f32 = 12.5;
pub const SMALL: f32 = 13.;
pub const BODY: f32 = 14.;
pub const SECTION: f32 = 15.;
pub const TITLE: f32 = 19.;
pub const HERO: f32 = 23.;

#[derive(Clone, Copy)]
pub struct Colors {
    pub bg: Color32,
    pub rail: Color32,
    pub list: Color32,
    pub card: Color32,
    pub raise: Color32,
    pub hover: Color32,
    pub input: Color32,
    pub rule: Color32,
    pub line: Color32,
    pub fg: Color32,
    pub sub: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub blue: Color32,
    pub bluehi: Color32,
    pub focus: Color32,
    pub tint: Color32,
    pub green: Color32,
    pub red: Color32,
    pub gold: Color32,
}

const DARK: Colors = Colors {
    bg: Color32::from_rgb(0x19, 0x1b, 0x20),
    rail: Color32::from_rgb(0x14, 0x16, 0x1a),
    list: Color32::from_rgb(0x1c, 0x1e, 0x23),
    card: Color32::from_rgb(0x22, 0x25, 0x2b),
    raise: Color32::from_rgb(0x28, 0x2c, 0x32),
    hover: Color32::from_rgb(0x2c, 0x30, 0x37),
    input: Color32::from_rgb(0x15, 0x17, 0x1c),
    rule: Color32::from_rgb(0x30, 0x33, 0x3b),
    line: Color32::from_rgb(0x39, 0x3d, 0x46),
    fg: Color32::from_rgb(0xf1, 0xf3, 0xf6),
    sub: Color32::from_rgb(0xad, 0xb3, 0xbf),
    muted: Color32::from_rgb(0x98, 0x9f, 0xab),
    accent: Color32::from_rgb(0x80, 0xaf, 0xff),
    blue: Color32::from_rgb(0x27, 0x68, 0xd4),
    bluehi: Color32::from_rgb(0x33, 0x78, 0xe8),
    focus: Color32::from_rgb(0x25, 0x38, 0x55),
    tint: Color32::from_rgb(0x26, 0x3b, 0x60),
    green: Color32::from_rgb(0x73, 0xd6, 0xad),
    red: Color32::from_rgb(0xff, 0x93, 0x96),
    gold: Color32::from_rgb(0xed, 0xbc, 0x6d),
};
const LIGHT: Colors = Colors {
    bg: Color32::from_rgb(0xfc, 0xfc, 0xfd),
    rail: Color32::from_rgb(0xef, 0xf1, 0xf5),
    list: Color32::from_rgb(0xf8, 0xf9, 0xfb),
    card: Color32::WHITE,
    raise: Color32::from_rgb(0xf1, 0xf3, 0xf7),
    hover: Color32::from_rgb(0xe9, 0xed, 0xf3),
    input: Color32::WHITE,
    rule: Color32::from_rgb(0xe1, 0xe4, 0xeb),
    line: Color32::from_rgb(0xd6, 0xda, 0xe2),
    fg: Color32::from_rgb(0x1a, 0x1c, 0x20),
    sub: Color32::from_rgb(0x50, 0x59, 0x67),
    muted: Color32::from_rgb(0x61, 0x6b, 0x79),
    accent: Color32::from_rgb(0x19, 0x5b, 0xc2),
    blue: Color32::from_rgb(0x27, 0x68, 0xd4),
    bluehi: Color32::from_rgb(0x33, 0x78, 0xe8),
    focus: Color32::from_rgb(0xde, 0xea, 0xff),
    tint: Color32::from_rgb(0xdc, 0xe9, 0xff),
    green: Color32::from_rgb(0x10, 0x77, 0x4e),
    red: Color32::from_rgb(0xbe, 0x33, 0x3c),
    gold: Color32::from_rgb(0x99, 0x60, 0x08),
};
pub fn palette(dark: bool) -> Colors {
    if dark { DARK } else { LIGHT }
}

pub fn colors(ui: &Ui) -> Colors {
    palette(ui.visuals().dark_mode)
}
