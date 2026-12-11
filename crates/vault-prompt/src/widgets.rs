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

/// The size of the lifetime's label.
const MENU_TEXT: f32 = SMALL + 0.5;
/// How tall the closed menu and each of its rows are.
const MENU_ROW: f32 = 30.0;

/// How long the user allows for, as one line that opens a short list: the
/// choice takes the room of a line, not of a row of buttons. Returns
/// whether the user picked another lifetime. While the list is open,
/// Escape closes it and nothing else.
pub fn lifetimes(
    ui: &mut Ui,
    look: &Look,
    current: &mut Lifetime,
    options: &[Lifetime],
    enabled: bool,
) -> bool {
    let palette = look.palette;
    let id = ui.make_persistent_id("lifetimes");
    let mut open = enabled && ui.data(|data| data.get_temp::<bool>(id).unwrap_or(false));
    let before = *current;

    let label = RichText::new(text::lifetime(*current)).size(MENU_TEXT);
    let galley = line(ui, label, ui.available_width() - 40.0);
    let wide = galley.size().x + 26.0;
    let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), MENU_ROW), Sense::hover());
    let button = Rect::from_center_size(row.center(), vec2(wide + 16.0, MENU_ROW));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(button, id.with("button"), sense);
    if response.clicked() {
        open = !open;
    }
    // From the keyboard the arrows step through the choices without the
    // list, and Enter or Space opens it.
    if enabled && response.has_focus() && !open {
        // The arrows are the menu's; otherwise egui also moves the focus on.
        ui.memory_mut(|memory| {
            memory.set_focus_lock_filter(
                response.id,
                egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
        let step = ui.input(|input| {
            if input.key_pressed(egui::Key::ArrowDown) || input.key_pressed(egui::Key::ArrowRight) {
                1
            } else if input.key_pressed(egui::Key::ArrowUp)
                || input.key_pressed(egui::Key::ArrowLeft)
            {
                -1
            } else {
                0
            }
        });
        if step != 0
            && let Some(at) = options.iter().position(|option| option == current)
        {
            let next = (at as i32 + step).rem_euclid(options.len() as i32) as usize;
            *current = options[next];
        }
    }

    let hover =
        ui.ctx()
            .animate_bool_with_time(response.id, enabled && (response.hovered() || open), 0.1);
    if hover > 0.0 {
        ui.painter().rect_filled(
            button,
            CornerRadius::same(RADIUS),
            palette.card_hover.gamma_multiply(hover),
        );
    }
    if response.has_focus() {
        ui.painter().rect_stroke(
            button,
            CornerRadius::same(RADIUS),
            Stroke::new(1.5, palette.accent),
            StrokeKind::Inside,
        );
    }
    let ink = if enabled {
        palette.muted.lerp_to_gamma(palette.text, hover)
    } else {
        palette.faint
    };
    let galley = line(
        ui,
        RichText::new(text::lifetime(*current)).size(MENU_TEXT),
        ui.available_width() - 40.0,
    );
    let start = pos2(button.center().x - wide / 2.0, row.center().y);
    ui.painter().galley(
        start - vec2(0.0, galley.size().y / 2.0),
        galley.clone(),
        ink,
    );
    chevron(
        ui.painter(),
        pos2(start.x + galley.size().x + 13.0, row.center().y),
        ink,
    );
    response.widget_info(|| {
        WidgetInfo::labeled(egui::Role::ComboBox, enabled, text::lifetime(*current))
    });

    if open {
        // Above the line, over what the prompt says: below it are only the
        // answer and the buttons, with no room for the list.
        let widest = options
            .iter()
            .map(|option| {
                line(
                    ui,
                    RichText::new(text::lifetime(*option)).size(MENU_TEXT),
                    f32::INFINITY,
                )
                .size()
                .x
            })
            .fold(0.0, f32::max);
        let list = vec2(widest + 54.0, MENU_ROW * options.len() as f32 + 8.0);
        let at = pos2(row.center().x - list.x / 2.0, button.top() - 6.0 - list.y);
        let area = egui::Area::new(id.with("list"))
            .order(egui::Order::Foreground)
            .fixed_pos(at)
            .show(ui.ctx(), |ui| {
                egui::Frame::new()
                    .fill(palette.card)
                    .stroke(Stroke::new(1.0, palette.border))
                    .corner_radius(radius())
                    .inner_margin(4)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (index, option) in options.iter().enumerate() {
                            let (rect, pick) = ui
                                .allocate_exact_size(vec2(list.x - 8.0, MENU_ROW), Sense::click());
                            let lit = pick.hovered() || pick.has_focus();
                            if lit {
                                ui.painter().rect_filled(
                                    rect,
                                    CornerRadius::same(RADIUS - 3),
                                    palette.card_hover,
                                );
                            }
                            if option == current {
                                tick(
                                    ui.painter(),
                                    pos2(rect.left() + 15.0, rect.center().y),
                                    palette.accent,
                                );
                            }
                            let galley = line(
                                ui,
                                RichText::new(text::lifetime(*option)).size(MENU_TEXT),
                                f32::INFINITY,
                            );
                            ui.painter().galley(
                                pos2(rect.left() + 30.0, rect.center().y - galley.size().y / 2.0),
                                galley,
                                palette.text,
                            );
                            pick.widget_info(|| {
                                WidgetInfo::selected(
                                    egui::Role::MenuItem,
                                    true,
                                    option == current,
                                    text::lifetime(*option),
                                )
                            });
                            if pick.clicked() {
                                *current = *option;
                                open = false;
                            }
                            let _ = index;
                        }
                    });
            });
        if area.response.clicked_elsewhere() && !response.clicked() {
            open = false;
        }
        if ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            open = false;
        }
    }
    ui.data_mut(|data| data.insert_temp(id, open));
    *current != before
}

/// A small downward chevron, centred on `centre`.
fn chevron(painter: &egui::Painter, centre: Pos2, color: Color32) {
    painter.add(PathShape::line(
        vec![
            centre + vec2(-3.5, -1.8),
            centre + vec2(0.0, 1.8),
            centre + vec2(3.5, -1.8),
        ],
        Stroke::new(1.5, color),
    ));
}

/// A check mark about 10 points wide, centred on `centre`.
fn tick(painter: &egui::Painter, centre: Pos2, color: Color32) {
    painter.add(PathShape::line(
        vec![
            centre + vec2(-4.5, 0.2),
            centre + vec2(-1.5, 3.2),
            centre + vec2(4.5, -3.5),
        ],
        Stroke::new(1.8, color),
    ));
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

/// What the fingerprint is doing.
#[derive(Clone, Copy, PartialEq)]
pub enum Mark {
    /// Nothing is being asked of a key.
    Still,
    /// A key is being asked: light runs out through the ridges.
    Waiting,
    /// The touch was not taken, this long ago: a shake and a flush of red.
    Wrong(f32),
    /// The touch was taken, this long ago: the ridges fill in and a check
    /// appears.
    Done(f32),
}

/// How long [`Mark::Done`] plays before the prompt may close.
pub const DONE_FOR: f32 = 0.75;
const WRONG_FOR: f32 = 0.9;

impl Mark {
    /// Whether it still moves, and has to be drawn again soon.
    fn moving(self) -> bool {
        match self {
            Mark::Still => false,
            Mark::Waiting => true,
            Mark::Wrong(since) => since < WRONG_FOR,
            Mark::Done(since) => since < DONE_FOR,
        }
    }
}

/// What stands where the password field is while the answer is a touch
/// of a security key: a large fingerprint, which says "touch" by itself.
/// `spoken` is what a screen reader reads for it.
pub fn touch(ui: &mut Ui, look: &Look, mark: Mark, spoken: &str) {
    let palette = look.palette;
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), TOUCH_MARK), Sense::hover());
    if mark.moving() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(16));
    }
    let time = ui.input(|input| input.time) as f32;
    // The mark reaches higher above its centre than below.
    let mut centre = rect.center() + vec2(0.0, 3.0);
    let ridges = fingerprint(centre);
    let rest = palette.faint.gamma_multiply(0.55);
    let painter = ui.painter();
    match mark {
        Mark::Still => draw_ridges(painter, &ridges, |_| palette.faint, 1.0),
        Mark::Waiting => {
            // A wave from the core outwards, slow enough to read as calm.
            draw_ridges(
                painter,
                &ridges,
                |ridge| {
                    let wave = (time * 2.4 - ridge as f32 * 0.75).cos().max(0.0);
                    rest.lerp_to_gamma(palette.accent, 0.25 + 0.75 * wave * wave)
                },
                1.0,
            );
        }
        Mark::Wrong(since) => {
            let shake = (since / 0.45).min(1.0);
            centre.x += (since * 44.0).sin() * 7.0 * (1.0 - shake);
            let red = 1.0 - (since / WRONG_FOR).min(1.0);
            let color = palette.accent.lerp_to_gamma(palette.error, red);
            draw_ridges(painter, &fingerprint(centre), |_| color, 1.0);
        }
        Mark::Done(since) => {
            draw_ridges(painter, &ridges, |_| rest, 1.0);
            let traced = ease((since / 0.38).min(1.0));
            draw_ridges(painter, &ridges, |_| palette.accent, traced);
            let pop = ((since - 0.3) / 0.25).clamp(0.0, 1.0);
            if pop > 0.0 {
                // Overshoots a little, then settles.
                let size = 11.0 * (ease(pop) + 0.18 * (pop * PI).sin());
                let at = centre + vec2(17.0, 13.0);
                painter.circle_filled(at, size + 2.5, palette.bg);
                painter.circle_filled(at, size, palette.accent);
                if pop > 0.5 {
                    let tick_ink = palette.on_accent.gamma_multiply((pop - 0.5) * 2.0);
                    tick(painter, at, tick_ink);
                }
            }
        }
    }
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Label, true, spoken));
}

/// Eases in and out, from 0 to 1.
fn ease(t: f32) -> f32 {
    t * t * (3.0 - 2.0 * t)
}

/// How tall the fingerprint's room is.
const TOUCH_MARK: f32 = 58.0;

/// Draws each ridge in the colour `color` gives for its index, from the
/// core out, each as far as `part` of its length.
fn draw_ridges(
    painter: &egui::Painter,
    ridges: &[(usize, Vec<Pos2>)],
    color: impl Fn(usize) -> Color32,
    part: f32,
) {
    const WIDTH: f32 = 2.5;
    for (ridge, points) in ridges {
        let color = color(*ridge);
        let points = first_part(points, part);
        if points.len() < 2 {
            continue;
        }
        // Round ends, which a path stroke does not have.
        for end in [points[0], points[points.len() - 1]] {
            painter.circle_filled(end, WIDTH / 2.0, color);
        }
        painter.add(PathShape::line(points, Stroke::new(WIDTH, color)));
    }
}

/// The start of a line, `part` of its length.
fn first_part(points: &[Pos2], part: f32) -> Vec<Pos2> {
    if part >= 1.0 {
        return points.to_vec();
    }
    let total: f32 = points
        .windows(2)
        .map(|pair| pair[0].distance(pair[1]))
        .sum();
    let mut left = total * part.max(0.0);
    let mut out = vec![points[0]];
    for pair in points.windows(2) {
        let step = pair[0].distance(pair[1]);
        if step >= left {
            out.push(pair[0] + (pair[1] - pair[0]) * (left / step.max(f32::EPSILON)));
            break;
        }
        left -= step;
        out.push(pair[1]);
    }
    out
}

/// A fingerprint about 40 by 44 points as lines, each with the index of the
/// ridge it is part of, from the core out: arches nested round one core,
/// their sides running down to different depths, a few of them broken.
fn fingerprint(centre: Pos2) -> Vec<(usize, Vec<Pos2>)> {
    const SCALE: f32 = 1.25;
    // Radius, how far the left and the right side run down below the
    // centre, and a break in the arch as two angles in degrees: 180 is the
    // left end, 270 the top, 360 the right end.
    type Ridge = (f32, f32, f32, Option<(f32, f32)>);
    const RIDGES: [Ridge; 5] = [
        (3.5, 7.0, 4.0, None),
        (7.5, 12.0, 9.0, None),
        (11.5, 15.0, 13.0, Some((205.0, 228.0))),
        (15.5, 14.0, 15.0, Some((300.0, 318.0))),
        (19.5, 9.0, 13.0, Some((235.0, 255.0))),
    ];
    let mut lines = Vec::new();
    for (index, (radius, left, right, gap)) in RIDGES.into_iter().enumerate() {
        let (radius, left, right) = (SCALE * radius, SCALE * left, SCALE * right);
        let wide = 0.82 * radius;
        let at = |degrees: f32| {
            let angle = degrees.to_radians();
            pos2(
                centre.x + wide * angle.cos(),
                centre.y + radius * angle.sin(),
            )
        };
        let arc = |from: f32, to: f32| -> Vec<Pos2> {
            let steps = ((to - from) / 6.0).ceil().max(2.0) as usize;
            (0..=steps)
                .map(|step| at(from + (to - from) * step as f32 / steps as f32))
                .collect()
        };
        let (gap_from, gap_to) = gap.unwrap_or((360.0, 360.0));
        let mut line = vec![pos2(centre.x - wide, centre.y + left)];
        line.extend(arc(180.0, gap_from));
        if gap.is_some() {
            lines.push((index, line));
            line = arc(gap_to, 360.0);
        }
        line.push(pos2(centre.x + wide, centre.y + right));
        lines.push((index, line));
    }
    lines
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
    // A quiet line with a mark before it, not a box: it qualifies what the
    // prompt says above, it is not the news. What it means for how long
    // access lasts, the choices in the menu already say.
    let color = look.palette.caution;
    let styled = |line: String| RichText::new(line).size(SMALL).color(color);
    const MARK: f32 = 18.0;
    let room = ui.available_width() - MARK;
    let lines = crate::view::balanced(ui, message, styled);
    let galley = WidgetText::from(styled(lines.join("\n"))).into_galley(
        ui,
        Some(TextWrapMode::Extend),
        room,
        TextStyle::Body,
    );
    let size = vec2(MARK + galley.size().x, galley.size().y);
    let (row, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), size.y), Sense::hover());
    let start = pos2(row.center().x - size.x / 2.0, row.top());
    warning(
        ui.painter(),
        start + vec2(6.0, galley.rows[0].rect().center().y),
        color,
    );
    ui.painter().galley(start + vec2(MARK, 0.0), galley, color);
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Label, true, message));
}

/// A warning triangle about 11 points wide, centred on `centre`.
fn warning(painter: &egui::Painter, centre: Pos2, color: Color32) {
    let stroke = Stroke::new(1.4, color);
    let top = centre + vec2(0.0, -5.0);
    let left = centre + vec2(-5.6, 4.6);
    let right = centre + vec2(5.6, 4.6);
    painter.add(PathShape::closed_line(vec![top, right, left], stroke));
    painter.line_segment([centre + vec2(0.0, -1.6), centre + vec2(0.0, 1.4)], stroke);
    painter.circle_filled(centre + vec2(0.0, 3.0), 0.8, color);
}
