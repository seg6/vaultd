//! The prompt's own controls.
//!
//! They are drawn here instead of using egui's stock widgets so the prompt
//! has one consistent look: flat surfaces, one accent colour for the action
//! that grants something, and a visible ring on whatever has keyboard focus.

use std::f32::consts::PI;

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind,
    TextStyle, TextWrapMode, TextureHandle, Ui, WidgetInfo, WidgetText, epaint::PathShape, pos2,
    vec2,
};
use vaultd_proto::Lifetime;

use crate::text;
use crate::theme::{BODY, CONTROL_HEIGHT, Palette, RADIUS, SMALL, Strong};

#[derive(Clone, Copy)]
pub struct Look {
    pub palette: Palette,
    pub strong: Strong,
}

fn radius() -> CornerRadius {
    CornerRadius::same(RADIUS)
}

/// Lays `text` out on one line, cut short with an ellipsis at `width`.
fn line(ui: &Ui, text: RichText, width: f32) -> std::sync::Arc<egui::Galley> {
    WidgetText::from(text).into_galley(ui, Some(TextWrapMode::Truncate), width, TextStyle::Body)
}

pub fn focus_ring(ui: &Ui, look: &Look, rect: Rect, response: &Response) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(2.5),
            CornerRadius::same(RADIUS + 2),
            Stroke::new(1.5, look.palette.accent),
            StrokeKind::Middle,
        );
    }
}

pub fn button(
    ui: &mut Ui,
    look: &Look,
    label: &str,
    primary: bool,
    enabled: bool,
    width: f32,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(width, CONTROL_HEIGHT), sense);
    let palette = look.palette;
    let hover = ui
        .ctx()
        .animate_bool_with_time(response.id, enabled && response.hovered(), 0.1);
    let pressed = enabled && response.is_pointer_button_down_on();

    let (mut fill, text, stroke) = if primary {
        (
            palette.accent.lerp_to_gamma(palette.accent_hover, hover),
            palette.on_accent,
            Stroke::NONE,
        )
    } else {
        (
            palette.card.lerp_to_gamma(palette.card_hover, hover),
            palette.text,
            Stroke::new(1.0, palette.border),
        )
    };
    let mut text = text;
    if pressed {
        fill = fill.lerp_to_gamma(palette.bg, 0.2);
    }
    if !enabled {
        fill = fill.lerp_to_gamma(palette.bg, 0.62);
        text = text.lerp_to_gamma(fill, 0.5);
    }
    ui.painter()
        .rect(rect, radius(), fill, stroke, StrokeKind::Inside);
    focus_ring(ui, look, rect, &response);

    let label_text = if primary {
        look.strong.text(label, BODY)
    } else {
        RichText::new(label).size(BODY)
    };
    let galley = line(ui, label_text, rect.width() - 16.0);
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, text);

    response.widget_info(|| WidgetInfo::labeled(egui::Role::Button, enabled, label));
    response
}

/// Room around a lifetime's label in its segment, on each side.
const SEGMENT_PADDING: f32 = 10.0;
/// The size of the lifetimes' labels.
const SEGMENT_TEXT: f32 = SMALL + 0.5;

/// How wide each lifetime's label is, in the weight of the selected one, so
/// a label that fits keeps fitting when it is picked.
fn segment_widths(ui: &Ui, look: &Look, options: &[Lifetime]) -> Vec<f32> {
    options
        .iter()
        .map(|option| {
            let label = look
                .strong
                .text(text::lifetime_short(*option), SEGMENT_TEXT);
            line(ui, label, f32::INFINITY).size().x
        })
        .collect()
}

/// The narrowest the choice of lifetimes can be with every label on one
/// line and room around it.
pub fn lifetimes_width(ui: &Ui, look: &Look, options: &[Lifetime]) -> f32 {
    let widest = segment_widths(ui, look, options)
        .into_iter()
        .fold(0.0, f32::max);
    (widest + 2.0 * SEGMENT_PADDING) * options.len() as f32 + 6.0
}

/// One choice out of a few, shown side by side.
///
/// The segments are all as wide, so none looks more important than
/// another: an equal share of the room, which [`lifetimes_width`] makes
/// sure the widest label fits in.
pub fn lifetimes(
    ui: &mut Ui,
    look: &Look,
    current: &mut Lifetime,
    options: &[Lifetime],
    enabled: bool,
) {
    const SIZE: f32 = SEGMENT_TEXT;
    let palette = look.palette;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::hover());
    ui.painter().rect(
        rect,
        radius(),
        palette.well,
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );
    let inner = rect.shrink(3.0);

    let each = inner.width() / options.len() as f32;

    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let mut left = inner.left();
    let mut previous_selected = false;
    for (index, option) in options.iter().enumerate() {
        let segment = Rect::from_min_size(pos2(left, inner.top()), vec2(each, inner.height()));
        left = segment.right();
        let id = ui.scope_id().with(("lifetime", index));
        let response = ui.interact(segment, id, sense);
        if response.clicked() {
            *current = *option;
        }
        let selected = *current == *option;
        let chosen = ui.ctx().animate_bool_with_time(id, selected, 0.12);
        let hover = enabled && response.hovered() && !selected;

        // A hairline between two neighbours when neither is the selected one.
        if index > 0 && !selected && !previous_selected {
            ui.painter().line_segment(
                [
                    pos2(segment.left(), segment.top() + 8.0),
                    pos2(segment.left(), segment.bottom() - 8.0),
                ],
                Stroke::new(1.0, palette.border),
            );
        }
        previous_selected = selected;

        if chosen > 0.0 {
            ui.painter().rect(
                segment,
                CornerRadius::same(RADIUS - 3),
                palette.card_hover.gamma_multiply(chosen),
                Stroke::new(1.0, palette.border.gamma_multiply(chosen)),
                StrokeKind::Inside,
            );
        }
        if response.has_focus() {
            ui.painter().rect_stroke(
                segment,
                CornerRadius::same(RADIUS - 3),
                Stroke::new(1.5, palette.accent),
                StrokeKind::Inside,
            );
        }
        let color = if selected || hover {
            palette.text
        } else {
            palette.muted
        };
        let color = if enabled {
            color
        } else {
            color.lerp_to_gamma(palette.well, 0.4)
        };
        let label = text::lifetime_short(*option);
        let label = if selected {
            look.strong.text(label, SIZE)
        } else {
            RichText::new(label).size(SIZE)
        };
        let galley = line(ui, label, segment.width());
        ui.painter()
            .galley(segment.center() - galley.size() / 2.0, galley, color);

        response.widget_info(|| {
            WidgetInfo::selected(
                egui::Role::RadioButton,
                enabled,
                selected,
                text::lifetime(*option),
            )
        });
    }
}

/// What stands for the requesting program at the top of the prompt.
pub enum Face {
    Icon(TextureHandle),
    /// No icon was found: the first letter of the name on a coloured tile.
    Letter(char),
    /// A program whose name proves nothing, such as a script runner.
    Unnamed(&'static str),
}

pub const FACE_SIZE: f32 = 64.0;

pub fn face(ui: &mut Ui, look: &Look, face: &Face, name: &str) {
    let palette = look.palette;
    let (rect, _) = ui.allocate_exact_size(vec2(FACE_SIZE, FACE_SIZE), Sense::hover());
    let painter = ui.painter();
    match face {
        Face::Icon(texture) => {
            painter.image(
                texture.id(),
                rect,
                Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                Color32::WHITE,
            );
        }
        Face::Letter(letter) => {
            painter.rect_filled(rect, CornerRadius::same(16), tint(name));
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                letter.to_uppercase(),
                look.strong.font(30.0),
                Color32::WHITE,
            );
        }
        Face::Unnamed(symbol) => {
            painter.rect(
                rect,
                CornerRadius::same(16),
                palette.card,
                Stroke::new(1.0, palette.border),
                StrokeKind::Inside,
            );
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                symbol,
                FontId::monospace(24.0),
                palette.muted,
            );
        }
    }

    // A small lock on the corner says what the program is reaching for.
    let centre = rect.right_bottom() - vec2(5.0, 5.0);
    painter.circle_filled(centre, 14.0, palette.bg);
    painter.circle_filled(centre, 11.5, palette.accent);
    lock(painter, centre, 1.0, palette.on_accent);
}

fn tint(name: &str) -> Color32 {
    const TINTS: [Color32; 6] = [
        Color32::from_rgb(0x4f, 0x7c, 0xe8),
        Color32::from_rgb(0x2f, 0x9e, 0x8f),
        Color32::from_rgb(0x8b, 0x62, 0xd9),
        Color32::from_rgb(0xd0, 0x6a, 0x4a),
        Color32::from_rgb(0x4a, 0x94, 0x4a),
        Color32::from_rgb(0xc2, 0x5c, 0x8e),
    ];
    let sum = name
        .bytes()
        .fold(0usize, |sum, byte| sum.wrapping_mul(31) + usize::from(byte));
    TINTS[sum % TINTS.len()]
}

/// A padlock about 10 by 12 points at `scale` 1.
pub fn lock(painter: &egui::Painter, centre: Pos2, scale: f32, color: Color32) {
    let body = Rect::from_center_size(
        centre + vec2(0.0, 2.2 * scale),
        vec2(9.5 * scale, 7.0 * scale),
    );
    painter.rect_filled(body, CornerRadius::same(2), color);
    let top = pos2(centre.x, centre.y - 1.4 * scale);
    let reach = 2.9 * scale;
    let shackle: Vec<Pos2> = (0..=12)
        .map(|step| {
            let angle = PI + PI * step as f32 / 12.0;
            pos2(top.x + reach * angle.cos(), top.y + reach * angle.sin())
        })
        .collect();
    let mut points = vec![pos2(top.x - reach, top.y + 1.6 * scale)];
    points.extend(shackle);
    points.push(pos2(top.x + reach, top.y + 1.6 * scale));
    painter.add(PathShape::line(points, Stroke::new(1.5 * scale, color)));
}

/// A key about 15 points wide, its bow at the left.
fn key(painter: &egui::Painter, left_centre: Pos2, color: Color32) {
    let stroke = Stroke::new(1.5, color);
    let bow = left_centre + vec2(4.0, 0.0);
    painter.circle_stroke(bow, 3.4, stroke);
    let end = left_centre + vec2(15.5, 0.0);
    painter.line_segment([bow + vec2(3.4, 0.0), end], stroke);
    for x in [11.2, 14.6] {
        let top = left_centre + vec2(x, 0.0);
        painter.line_segment([top, top + vec2(0.0, 3.6)], stroke);
    }
}

pub struct Row<'a> {
    pub label: &'a str,
    /// A row that stands for items without a name here.
    pub quiet: bool,
}

/// The list of what is asked for.
pub fn rows(ui: &mut Ui, look: &Look, rows: &[Row<'_>]) {
    const ROW: f32 = 40.0;
    let palette = look.palette;
    let (rect, _) = ui.allocate_exact_size(
        vec2(ui.available_width(), ROW * rows.len() as f32),
        Sense::hover(),
    );
    ui.painter().rect(
        rect,
        radius(),
        palette.card,
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );
    for (index, row) in rows.iter().enumerate() {
        let area = Rect::from_min_size(
            pos2(rect.left(), rect.top() + ROW * index as f32),
            vec2(rect.width(), ROW),
        );
        if index > 0 {
            ui.painter().line_segment(
                [
                    pos2(area.left() + 1.0, area.top()),
                    pos2(area.right() - 1.0, area.top()),
                ],
                Stroke::new(1.0, palette.border),
            );
        }
        let right = area.right() - 14.0;
        let mut left = area.left() + 14.0;
        if !row.quiet {
            key(ui.painter(), pos2(left, area.center().y), palette.muted);
            left += 26.0;
        }
        let (label, color) = if row.quiet {
            (RichText::new(row.label).size(BODY), palette.muted)
        } else {
            (RichText::new(row.label).size(BODY), palette.text)
        };
        let galley = line(ui, label, right - left);
        ui.painter().galley(
            pos2(left, area.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
    }
    // A screen reader gets the list as one sentence.
    let spoken = rows
        .iter()
        .map(|row| row.label)
        .collect::<Vec<_>>()
        .join(", ");
    let response = ui.interact(rect, ui.scope_id().with("items"), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Label, true, &spoken));
}

pub fn caution(ui: &mut Ui, look: &Look, message: &str) {
    egui::Frame::new()
        .fill(look.palette.caution_bg)
        .corner_radius(radius())
        .inner_margin(egui::Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let styled = |line: String| RichText::new(line).size(SMALL).color(look.palette.caution);
            let lines = crate::view::balanced(ui, message, styled).join("\n");
            ui.label(styled(lines));
        });
}
