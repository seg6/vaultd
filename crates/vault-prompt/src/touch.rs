//! Shared security key feedback for the consent and vault windows.

use crate::theme::Palette;
use eframe::egui::{
    self, Color32, Pos2, Sense, Stroke, Ui, WidgetInfo, epaint::PathShape, pos2, vec2,
};
use std::f32::consts::PI;

pub fn tick(painter: &egui::Painter, centre: Pos2, color: Color32) {
    painter.add(PathShape::line(
        vec![
            centre + vec2(-4.5, 0.2),
            centre + vec2(-1.5, 3.2),
            centre + vec2(4.5, -3.5),
        ],
        Stroke::new(1.8, color),
    ));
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
pub fn touch(ui: &mut Ui, palette: Palette, mark: Mark, spoken: &str) {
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
