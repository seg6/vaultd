//! A password field that keeps one copy of what is typed.
//!
//! egui's own text field records an undo history and hands copies of its
//! text to the layout code. This one holds the password in a single buffer
//! that never reallocates, draws dots instead of laying out text, and wipes
//! the buffer when it is taken or dropped. Editing is at the end only.

use eframe::egui::{
    self, CornerRadius, Event, FontId, ImeEvent, Key, Rect, Response, Sense, Stroke, StrokeKind,
    Ui, Vec2, WidgetInfo, accesskit, pos2, vec2,
};
use vaultd_proto::Secret;
use zeroize::{Zeroize, Zeroizing};

use crate::theme::Palette;
use crate::theme::{BODY, CONTROL_HEIGHT, RADIUS};
use eframe::egui::{Color32, Pos2, epaint::PathShape};
use std::f32::consts::PI;

/// Bytes of password accepted. The buffer is allocated once at this size.
pub const LIMIT: usize = 1024;

const HEIGHT: f32 = CONTROL_HEIGHT;
const DOT_RADIUS: f32 = 3.5;
const DOT_STEP: f32 = 13.0;
/// Room at the left for the padlock.
const LEFT: f32 = 38.0;
const RIGHT: f32 = 12.0;

pub struct PasswordField {
    text: Zeroizing<String>,
    filtered: bool,
    multiline: bool,
}

impl Default for PasswordField {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordField {
    pub fn new() -> Self {
        PasswordField {
            text: Zeroizing::new(String::with_capacity(LIMIT)),
            filtered: false,
            multiline: false,
        }
    }

    /// The desktop note field shares the password buffer and masking.
    /// Authentication fields never accept line breaks.
    pub fn note() -> Self {
        Self {
            multiline: true,
            ..Self::new()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn filtered(&self) -> bool {
        self.filtered
    }

    pub fn clear(&mut self) {
        self.filtered = false;
        // Wipes the whole allocation and keeps it for the next attempt.
        self.text.zeroize();
    }

    /// Moves the password out and wipes the field.
    pub fn take(&mut self) -> Secret {
        let secret = Secret::new(self.text.as_bytes().to_vec());
        self.clear();
        secret
    }

    pub fn push(&mut self, input: &str) {
        for c in input.chars() {
            if c.is_control() && !(self.multiline && c == '\n') {
                self.filtered = true;
                continue;
            }
            // Staying within the first allocation means no stale copy is
            // left behind by a reallocation.
            if self.text.len() + c.len_utf8() > LIMIT {
                self.filtered = true;
                break;
            }
            self.text.push(c);
        }
    }

    fn handle(&mut self, event: &Event) {
        match event {
            Event::Text(text) | Event::Paste(text) | Event::Ime(ImeEvent::Commit(text)) => {
                self.push(text);
            }
            Event::Key {
                key: Key::Enter,
                pressed: true,
                ..
            } if self.multiline => self.push("\n"),
            Event::Key {
                key: Key::Backspace,
                pressed: true,
                modifiers,
                ..
            } => {
                if modifiers.ctrl || modifiers.alt || modifiers.command {
                    self.clear();
                } else {
                    self.text.pop();
                }
            }
            Event::Key {
                key: Key::U,
                pressed: true,
                modifiers,
                ..
            } if modifiers.ctrl => self.clear(),
            _ => {}
        }
    }

    /// Draws the field. `label` is what a screen reader calls it.
    pub fn show(&mut self, ui: &mut Ui, palette: Palette, enabled: bool, label: &str) -> Response {
        let sense = if enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let (rect, mut response) =
            ui.allocate_exact_size(vec2(ui.available_width(), HEIGHT), sense);
        if response.clicked() {
            response.request_focus();
        }
        let focused = enabled && response.has_focus();

        let before = self.text.chars().count();
        if focused {
            ui.input(|input| {
                for event in &input.events {
                    self.handle(event);
                }
            });
        }
        let count = self.text.chars().count();
        if count != before {
            response.mark_changed();
        }

        let stroke = if focused {
            Stroke::new(1.5, palette.accent)
        } else {
            Stroke::new(1.0, palette.border)
        };
        let ink = if enabled { palette.text } else { palette.faint };
        let painter = ui.painter_at(rect);
        painter.rect(
            rect,
            CornerRadius::same(RADIUS),
            palette.well,
            stroke,
            StrokeKind::Inside,
        );
        lock(
            &painter,
            pos2(rect.left() + 19.0, rect.center().y - 1.0),
            1.0,
            if focused {
                palette.muted
            } else {
                palette.faint
            },
        );

        // Show the tail when there are more characters than fit.
        let room = ((rect.width() - LEFT - RIGHT - 4.0) / DOT_STEP)
            .floor()
            .max(1.0) as usize;
        let shown = count.min(room);
        let y = rect.center().y;
        let mut x = rect.left() + LEFT + DOT_RADIUS;
        for _ in 0..shown {
            painter.circle_filled(pos2(x, y), DOT_RADIUS, ink);
            x += DOT_STEP;
        }
        let caret =
            Rect::from_center_size(pos2(x - DOT_RADIUS + 1.0, y), Vec2::new(1.5, HEIGHT * 0.45));
        if count == 0 {
            painter.text(
                pos2(rect.left() + LEFT, y),
                egui::Align2::LEFT_CENTER,
                label,
                FontId::proportional(BODY),
                palette.faint,
            );
        }
        if focused {
            let time = ui.input(|input| input.time);
            if ((time * 2.0) as u64).is_multiple_of(2) {
                painter.rect_filled(caret, 0.0, palette.accent);
            }
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
            // Lets an on-screen keyboard or input method know text goes here,
            // and that it is a password.
            ui.output_mut(|output| {
                output.ime = Some(egui::output::IMEOutput {
                    purpose: egui::IMEPurpose::Password,
                    rect,
                    cursor_rect: caret,
                    should_interrupt_composition: false,
                });
            });
        }

        // A screen reader hears the label and how many characters there are,
        // never the characters.
        let masked = "\u{2022}".repeat(count);
        let masked_before = "\u{2022}".repeat(before);
        response.widget_info(|| WidgetInfo::text_edit(enabled, &masked_before, &masked, label));
        ui.ctx().accesskit_node_builder(response.id, |node| {
            node.set_role(accesskit::Role::PasswordInput);
            node.set_label(label);
        });
        response
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Modifiers;

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn only_notes_accept_line_breaks() {
        let mut field = PasswordField::note();
        field.handle(&Event::Paste("one\ntwo".into()));
        field.handle(&key(Key::Enter, Modifiers::NONE));
        assert_eq!(field.take().expose(), b"one\ntwo\n");
        let mut password = PasswordField::new();
        password.push("one\ntwo");
        assert!(password.filtered());
    }

    #[test]
    fn typing_pasting_and_erasing() {
        let mut field = PasswordField::new();
        field.handle(&Event::Text("ab".to_owned()));
        field.handle(&Event::Paste("c\u{e9}".to_owned()));
        field.handle(&Event::Ime(ImeEvent::Commit("\u{65e5}".to_owned())));
        field.handle(&key(Key::Backspace, Modifiers::NONE));
        assert_eq!(field.take().expose(), "abc\u{e9}".as_bytes());
        assert!(field.is_empty());

        field.handle(&Event::Text("abc".to_owned()));
        field.handle(&key(Key::U, Modifiers::CTRL));
        assert!(field.is_empty());
    }

    #[test]
    fn control_characters_are_dropped() {
        let mut field = PasswordField::new();
        field.handle(&Event::Paste("a\nb\tc\r\u{0}".to_owned()));
        assert_eq!(field.take().expose(), b"abc");
    }

    #[test]
    fn the_buffer_never_grows() {
        let mut field = PasswordField::new();
        let start = field.text.as_ptr();
        field.handle(&Event::Paste("x".repeat(LIMIT * 3)));
        // A three-byte character does not fit in the last two bytes.
        field.handle(&key(Key::Backspace, Modifiers::NONE));
        field.handle(&key(Key::Backspace, Modifiers::NONE));
        field.handle(&Event::Text("\u{65e5}".to_owned()));
        assert_eq!(field.text.len(), LIMIT - 2);
        assert_eq!(field.text.as_ptr(), start);
        assert_eq!(field.text.capacity(), LIMIT);
    }

    #[test]
    fn taking_the_password_wipes_the_buffer() {
        let mut field = PasswordField::new();
        field.handle(&Event::Text("secret".to_owned()));
        let start = field.text.as_ptr();
        let taken = field.take();
        assert_eq!(taken.expose(), b"secret");
        // SAFETY: the allocation is still owned by the field; only its
        // length was reset.
        let old = unsafe { std::slice::from_raw_parts(start, 6) };
        assert_eq!(old, &[0u8; 6]);
    }
}
