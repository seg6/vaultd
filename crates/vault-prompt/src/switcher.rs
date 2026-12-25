//! Device choices occupy the same space during discovery, approval and retry.
use crate::theme::{Palette, SMALL};
use crate::touch::tick;
use eframe::egui::{self, Rect, Sense, Stroke, StrokeKind, Ui, WidgetInfo, vec2};
use vaultd_proto::{
    shown::legible,
    token::{DeviceInfo, KeyChoices},
};

const HEIGHT: f32 = 36.;
const WIDTH: f32 = 240.;

fn label(choices: &KeyChoices, device: &DeviceInfo) -> String {
    let name = device.kind.name(&device.product);
    let duplicate = choices
        .devices
        .iter()
        .any(|d| d.path != device.path && d.kind.name(&d.product) == name);
    if duplicate {
        // Put the distinguishing part first so it survives truncation.
        let path = legible(device.path.trim_start_matches("/dev/"), 16);
        format!("{path} · {}", legible(name, 26))
    } else {
        legible(name, 26)
    }
}

/// Both choices are visible in the common two-key case. A longer list
/// opens above the control, within the fixed-size approval window.
pub fn picker(ui: &mut Ui, choices: &mut KeyChoices) -> bool {
    let palette = Palette::of(ui);
    let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), HEIGHT), Sense::hover());
    let track = Rect::from_center_size(row.center(), vec2(row.width().min(WIDTH), HEIGHT));
    let selected = choices.selected();
    let mut next = None;
    match choices.devices.as_slice() {
        [] => {}
        [only] => {
            text(ui, row, &label(choices, only), palette.muted);
        }
        [first, second] => {
            ui.painter().rect_filled(track, 10., palette.card);
            let area = track.shrink(3.);
            let mut left = area;
            let mut right = area;
            left.max.x = area.center().x - 1.;
            right.min.x = area.center().x + 1.;
            // Ranking can change after a successful switch. Keep each
            // control in the same place the next time the window opens.
            let order = |d: &DeviceInfo| (d.kind.is_nod(), label(choices, d));
            let (first, second) = if order(first) > order(second) {
                (second, first)
            } else {
                (first, second)
            };
            for (device, rect) in [(first, left), (second, right)] {
                let current = selected == Some(device);
                let name = label(choices, device);
                let id = ui.make_persistent_id(("key", &device.path));
                let response = ui.interact(rect, id, Sense::click());
                response.widget_info(|| {
                    WidgetInfo::selected(egui::Role::RadioButton, true, current, &name)
                });
                if current {
                    ui.painter().rect(
                        rect,
                        7.,
                        palette.bg,
                        Stroke::new(1., palette.border),
                        StrokeKind::Inside,
                    );
                } else if response.hovered() {
                    ui.painter().rect_filled(rect, 7., palette.card_hover);
                }
                if response.has_focus() {
                    ui.painter().rect_stroke(
                        rect,
                        7.,
                        Stroke::new(1.5, palette.accent),
                        StrokeKind::Inside,
                    );
                }
                let ink = if current { palette.text } else { palette.muted };
                let mut title = rect.shrink2(vec2(6., 0.));
                if current {
                    title.min.x += 16.;
                }
                let start = text(ui, title, &name, ink);
                if current {
                    tick(ui.painter(), start - vec2(11., 0.), palette.accent);
                }
                if response.clicked() && !current {
                    next = Some(device.path.clone());
                }
                response.on_hover_text(format!("{name} · {}", device.kind.label()));
            }
        }
        devices => {
            let name = selected
                .map(|d| label(choices, d))
                .unwrap_or_else(|| "Select device".into());
            let response = ui.interact(track, ui.make_persistent_id("keys"), Sense::click());
            response.widget_info(|| WidgetInfo::labeled(egui::Role::Button, true, &name));
            let fill = if response.hovered() {
                palette.card_hover
            } else {
                palette.card
            };
            let edge = if response.has_focus() {
                palette.accent
            } else {
                palette.border
            };
            ui.painter()
                .rect(track, 9., fill, Stroke::new(1., edge), StrokeKind::Inside);
            text(ui, track.shrink2(vec2(28., 0.)), &name, palette.text);
            let at = track.right_center() - vec2(18., 0.);
            ui.painter().add(egui::Shape::line(
                vec![at - vec2(4., 2.), at + vec2(0., 2.), at + vec2(4., -2.)],
                Stroke::new(1.5, palette.muted),
            ));
            egui::Popup::menu(&response)
                .align(egui::RectAlign::TOP)
                .width(track.width())
                .show(|ui| {
                    egui::ScrollArea::vertical()
                        .max_height(136.)
                        .show(ui, |ui| {
                            for d in devices {
                                let current = selected == Some(d);
                                let name = format!("{} · {}", label(choices, d), d.kind.label());
                                if ui.selectable_label(current, name).clicked() && !current {
                                    next = Some(d.path.clone());
                                }
                            }
                        });
                });
        }
    }
    if let Some(path) = next {
        choices.selected = Some(path);
        return true;
    }
    false
}

fn text(ui: &Ui, rect: Rect, name: &str, color: egui::Color32) -> egui::Pos2 {
    let galley = egui::WidgetText::from(egui::RichText::new(name).size(SMALL + 0.5)).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        rect.width(),
        egui::TextStyle::Body,
    );
    let start = rect.center() - vec2(galley.size().x * 0.5, 0.);
    ui.painter()
        .galley(start - vec2(0., galley.size().y * 0.5), galley, color);
    start
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultd_proto::token::KeyKind;

    #[test]
    fn switching_uses_the_same_targets_regardless_of_preference() {
        let mut choices = KeyChoices {
            devices: vec![
                DeviceInfo {
                    path: "phone".into(),
                    kind: KeyKind::FaceId,
                    product: "nod".into(),
                },
                DeviceInfo {
                    path: "reader".into(),
                    kind: KeyKind::Fingerprint,
                    product: "YubiKey FIDO+CCID".into(),
                },
            ],
            selected: Some("reader".into()),
        };
        let ctx = egui::Context::default();
        let frame = |choices: &mut KeyChoices, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(328., 100.))),
                events,
                ..Default::default()
            };
            let mut changed = false;
            let mut output = ctx.run_ui(input, |ui| {
                ui.spacing_mut().item_spacing.y = 0.;
                changed |= picker(ui, choices);
                assert_eq!(ui.cursor().min.y, HEIGHT);
            });
            output.textures_delta.clear();
            changed
        };
        let _ = frame(&mut KeyChoices::default(), vec![]);
        let _ = frame(&mut choices, vec![]);
        for (x, expected) in [(224., "phone"), (104., "reader")] {
            let pos = egui::pos2(x, HEIGHT / 2.);
            for pressed in [true, false] {
                let click = egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                };
                assert_eq!(
                    frame(&mut choices, vec![egui::Event::PointerMoved(pos), click]),
                    !pressed
                );
            }
            assert_eq!(choices.selected.as_deref(), Some(expected));
            choices.devices.reverse();
            assert!(!frame(&mut choices, vec![]));
        }
    }
}
