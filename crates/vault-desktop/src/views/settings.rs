use super::*;
use vaultd_proto::{Approval, IdleTimeout};

fn setting(ui: &mut Ui, label: &str, width: f32, body: impl FnOnce(&mut Ui)) {
    let r = band(ui, 58.).shrink2(vec2(16., 0.));
    put(
        ui,
        slice(r, 0., width + 10.),
        Align::LEFT,
        bold(ui, label, BODY),
    );
    let rect = end(r, width).shrink2(vec2(0., (r.height() - FIELD_HEIGHT) / 2.));
    ui.push_id(label, |ui| {
        let mut slot = ui.new_child(UiBuilder::new().max_rect(rect));
        body(&mut slot);
    });
}

fn toggle(ui: &mut Ui, label: &str, value: &mut bool) {
    setting(ui, label, 46., |ui| {
        let r = band(ui, FIELD_HEIGHT);
        let response = hit(ui, r, label);
        if response.clicked() {
            *value = !*value;
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::CheckBox, ui.is_enabled(), *value, label)
        });
        let p = colors(ui);
        let track = Rect::from_center_size(r.center(), vec2(44., 24.));
        ui.painter()
            .rect_filled(track, 12, if *value { p.blue } else { p.line });
        let center = track.center() + vec2(if *value { 10. } else { -10. }, 0.);
        ui.painter().circle_filled(center, 9., Color32::WHITE);
    });
}

fn approval(ui: &mut Ui, label: &str, value: &mut Approval) {
    setting(ui, label, 178., |ui| {
        select(
            ui,
            "proof",
            value,
            [
                (Approval::Always, "Always".into()),
                (Approval::Recent, "Reuse for 1 minute".into()),
            ],
        )
    });
}

impl Browser<'_> {
    pub(super) fn settings(&mut self, ui: &mut Ui, d: &Snapshot) {
        let mut draft = self.nav.settings.unwrap_or(d.settings);
        caption(ui, "Desktop session");
        card(ui, |ui| {
            setting(ui, "Lock after inactivity", 178., |ui| {
                select(
                    ui,
                    "idle",
                    &mut draft.idle,
                    [
                        (IdleTimeout::One, "1 minute".into()),
                        (IdleTimeout::Five, "5 minutes".into()),
                        (IdleTimeout::Fifteen, "15 minutes".into()),
                        (IdleTimeout::Thirty, "30 minutes".into()),
                    ],
                );
            });
            divider(ui);
            toggle(ui, "Lock on screen lock", &mut draft.screen_lock);
            divider(ui);
            toggle(ui, "Lock on suspend", &mut draft.suspend);
        });
        ui.add_space(10.);
        paragraph(
            ui,
            "Desktop lock leaves the vault available to apps. Sessions end after 8 hours. The session service can still lock the whole vault on suspend.",
        );
        section(ui, "Verification");
        card(ui, |ui| {
            approval(ui, "Reveal or copy secrets", &mut draft.reveal);
            divider(ui);
            approval(ui, "Connect or grant access", &mut draft.share);
            divider(ui);
            field(
                ui,
                "Export, credentials and security settings",
                "Always",
                false,
            );
        });
        ui.add_space(10.);
        paragraph(
            ui,
            "You can reuse a verification for up to 60 seconds. Activity never extends it.",
        );
        if d.status.mode == Mode::System {
            ui.add_space(8.);
            paragraph(
                ui,
                "System mode requires administrator approval for new grants. Use vaultctl to grant access.",
            );
        }
        self.nav.settings = (draft != d.settings).then_some(draft);
        let r = actions(ui);
        if Button::new("Discard changes")
            .enabled(draft != d.settings)
            .left(ui, r)
        {
            self.nav.settings = None;
        }
        if Button::primary("Save changes")
            .enabled(draft != d.settings)
            .right(ui, r)
        {
            self.emit(Message::SaveSettings(draft));
        }

        section(ui, "Appearance for this window");
        let mut theme = usize::from(ui.visuals().dark_mode);
        segment(
            ui,
            &[(Icon::Device, "Light"), (Icon::Device, "Dark")],
            &mut theme,
        );
        if (theme == 1) != ui.visuals().dark_mode {
            ui.ctx().set_theme(if theme == 1 {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            })
        }
        section(ui, "About");
        card(ui, |ui| {
            field(ui, "vaultd", env!("CARGO_PKG_VERSION"), false);
            divider(ui);
            field(
                ui,
                "Protocol",
                &vaultd_proto::PROTOCOL_VERSION.to_string(),
                false,
            );
        });
    }
}
