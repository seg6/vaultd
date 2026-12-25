use super::*;
use vault_prompt::touch;

fn center(ui: &mut Ui, label: &str, size: f32, weight: u16, color: Color32) {
    let line = band(ui, size + 8.);
    put(
        ui,
        line,
        Align::Center,
        text(ui, label, size, weight, color),
    );
}

fn purpose_text(purpose: DesktopPurpose) -> (&'static str, &'static str) {
    match purpose {
        DesktopPurpose::Reveal(_) => ("Reveal secret", "The value will be visible for 15 seconds."),
        DesktopPurpose::Share(..) => (
            "Approve access",
            "Verify the connection and permissions you reviewed.",
        ),
        DesktopPurpose::Replace(_) => (
            "Replace secret",
            "This changes the value stored in the vault.",
        ),
        DesktopPurpose::Delete(_) => ("Delete secret", "This permanently removes the secret."),
        DesktopPurpose::Revoke(_) => ("Revoke permission", "This removes the selected permission."),
        DesktopPurpose::Disconnect(..) => (
            "Disconnect application",
            "This removes the selected lookup connection.",
        ),
        DesktopPurpose::Settings(_) => (
            "Save security settings",
            "Other desktop sessions will close.",
        ),
    }
}

impl Gate {
    pub(super) fn authenticate(
        &mut self,
        ctx: &egui::Context,
        busy: bool,
        error: &str,
        purpose: Option<DesktopPurpose>,
    ) -> Option<Message> {
        let approving = purpose.is_some();
        let mut action = None;
        let close = dialog(
            ctx,
            egui::Id::unique(("verification", approving)),
            412.,
            "",
            false,
            |ui| {
                let p = colors(ui);
                let touching = self.method == Method::Touch || busy && self.method == Method::Pin;
                if busy && let Some(picker) = &self.picker {
                    picker.poll(&mut self.choices);
                    self.key_kind = self.choices.prompt_kind();
                }
                let discovering =
                    touching && self.choices.devices.is_empty() && (busy || self.automatic);
                let title = if discovering {
                    "Verifying your identity"
                } else if touching && (busy || self.automatic) {
                    use vaultd_proto::token::KeyKind;
                    match self.key_kind {
                        KeyKind::FaceId => "Approve with Face ID",
                        KeyKind::TouchId => "Approve with Touch ID",
                        KeyKind::Phone => "Approve in nod",
                        KeyKind::Multiple => "Choose a security key",
                        KeyKind::Hardware => "Use your security key",
                        KeyKind::Fingerprint => "Use your fingerprint",
                    }
                } else if touching && self.can_switch {
                    "Verify with your security key"
                } else if touching {
                    "Security key required"
                } else if self.method == Method::Pin {
                    "Enter your key PIN"
                } else if self.locked {
                    "Unlock vault"
                } else if let Some(purpose) = purpose {
                    purpose_text(purpose).0
                } else {
                    "Verify your identity"
                };
                let vault = if self.system {
                    "system vault"
                } else {
                    "personal vault"
                };
                let detail = if let Some(purpose) = purpose {
                    let (action, description) = purpose_text(purpose);
                    if touching || self.method == Method::Pin {
                        action.to_owned()
                    } else {
                        description.to_owned()
                    }
                } else if let Some(notice) = self.notice {
                    notice.to_owned()
                } else if self.locked {
                    format!("Unlock your {vault} to continue.")
                } else if touching {
                    format!("Approve access to your {vault}.")
                } else if self.method == Method::Pin {
                    "Use the PIN set on your security key.".into()
                } else {
                    format!("Enter your {vault} password to continue.")
                };
                ui.add_space(6.);
                if touching {
                    let mark = if busy {
                        touch::Mark::Waiting
                    } else {
                        touch::Mark::Still
                    };
                    touch::touch(
                        ui,
                        Palette::of(ui),
                        (!discovering).then_some(self.key_kind),
                        mark,
                        title,
                    );
                } else {
                    let r = band(ui, 58.);
                    mark(ui, r.center(), Mark::Logo, 54.);
                }
                ui.add_space(12.);
                center(ui, title, HERO, 650, p.fg);
                center(ui, &detail, BODY, 400, p.sub);
                ui.add_space(18.);
                if !error.is_empty() {
                    message(ui, &safe(error));
                    ui.add_space(14.);
                }
                if touching && self.automatic && !busy && ui.input(|i| i.focused) {
                    action = Some(Message::Verify);
                }
                let mut enter = false;
                if !touching {
                    let hint = if self.method == Method::Pin {
                        "Security key PIN"
                    } else {
                        "Vault password"
                    };
                    let field = self.proof.show(ui, Palette::of(ui), !busy, hint);
                    if self.focus && !busy {
                        field.request_focus();
                        self.focus = false;
                    }
                    enter = field.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if self.proof.filtered() {
                        message(ui, "Enter a single line up to 1024 bytes.");
                        let r = actions(ui);
                        if Button::new("Clear").at(ui, r) {
                            self.proof.clear();
                            self.focus = true;
                        }
                        return;
                    }
                }
                if busy {
                    if touching && let Some(picker) = &self.picker {
                        if vault_prompt::touch::picker(ui, &mut self.choices) {
                            self.proof.clear();
                            picker.switch(&self.choices);
                        }
                        return;
                    }
                    center(
                        ui,
                        if touching {
                            "Waiting for approval"
                        } else {
                            "Verifying..."
                        },
                        SMALL,
                        550,
                        p.accent,
                    );
                    return;
                }
                let submit = if touching {
                    if error.is_empty() {
                        "Use security key"
                    } else {
                        "Try again"
                    }
                } else if self.locked {
                    "Unlock"
                } else {
                    "Verify"
                };
                let valid = touching || !self.proof.is_empty();
                let r = if touching { band(ui, 38.) } else { actions(ui) };
                if Button::primary(submit).enabled(valid).at(ui, r) || valid && enter {
                    action = Some(Message::Verify);
                }
                if self.show_switch() || approving {
                    ui.add_space(10.);
                    let r = band(ui, 34.);
                    if self.show_switch() {
                        let (label, other) = if self.method == Method::Password {
                            ("Use security key", Method::Touch)
                        } else {
                            ("Use password", Method::Password)
                        };
                        let switch = Button::link(label);
                        let clicked = if approving {
                            switch.right(ui, r)
                        } else {
                            switch.at(ui, r)
                        };
                        if clicked {
                            action = Some(Message::SwitchMethod(other));
                        }
                    }
                    if approving && Button::new("Cancel").kind(Kind::Bare).left(ui, r) {
                        action = Some(Message::CancelApproval);
                    }
                }
            },
        );
        if approving && close && !busy {
            Some(Message::CancelApproval)
        } else {
            action
        }
    }
}
