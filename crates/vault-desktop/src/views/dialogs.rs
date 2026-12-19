use super::*;

impl Dialog {
    fn title(&self, d: &Snapshot) -> (&'static str, f32) {
        let l = &d.lookups;
        match self {
            Self::Form(f) if f.discarding => ("Discard changes?", FORM_WIDTH),
            Self::Form(f) => match f.destination {
                Destination::New(_) => ("New secret", FORM_WIDTH),
                Destination::Edit(_) => ("Edit secret", FORM_WIDTH),
            },
            Self::Delete { .. } => ("Delete secret?", FORM_WIDTH),
            Self::Reveal(_) => ("Reveal secret?", FORM_WIDTH),
            Self::Visible { .. } => ("Secret value", FORM_WIDTH),
            Self::Flow(f) => (
                match f.step {
                    Step::App => "Choose an application",
                    Step::Listen(_) if !l.observed.is_empty() => "Lookup detected",
                    Step::Listen(_) if l.remaining == 0 => "No lookup detected",
                    Step::Listen(_) => "Detect lookup",
                    Step::Choose(_) => "Choose a secret",
                    Step::Review { .. } => "Connect secret",
                },
                FLOW_WIDTH,
            ),
            Self::Connection(c) => (
                match c.view {
                    ConnectionView::Test { .. } if c.released(d) => "Secret released",
                    ConnectionView::Test { .. } => "Test the connection",
                    ConnectionView::Manage => "Manage connection",
                    ConnectionView::Disconnect { .. } => "Disconnect lookup?",
                    ConnectionView::Grant { .. } => "Approve read access",
                },
                FLOW_WIDTH,
            ),
            Self::Access(_) => ("Read permissions", FORM_WIDTH),
            Self::Check(_) => ("Check access", 456.),
        }
    }

    pub(super) fn overlay(
        &mut self,
        ctx: &egui::Context,
        d: &Snapshot,
        busy: bool,
        error: &str,
    ) -> Option<Message> {
        let (title, width) = self.title(d);
        let id = egui::Id::unique(("vault-form", title));
        let inv = &d.inventory;
        let mut action = None;
        let close = dialog(ctx, id, width, title, busy, |ui| {
            if !error.is_empty() {
                message(ui, &safe(error));
                ui.add_space(12.)
            }
            match self {
                Self::Form(f) if f.discarding => {
                    paragraph(ui, "Your changes have not been saved.");
                    let r = actions(ui);
                    if Button::new("Keep editing").left(ui, r) {
                        action = Some(Message::Resume)
                    }
                    if Button::new("Discard").kind(Kind::Danger).right(ui, r) {
                        action = Some(Message::Discard)
                    }
                }
                Self::Form(f) => match f.destination {
                    Destination::New(_) => f.create(ui, inv, &mut action),
                    Destination::Edit(t) => {
                        if let Some(it) = inv.item(t.id) {
                            f.edit_view(ui, d, inv, it, &mut action)
                        }
                    }
                },
                Self::Reveal(target) | Self::Delete { target, .. } => {
                    let Some(it) = inv.item(target.id) else {
                        return;
                    };
                    card(ui, |ui| {
                        field(ui, "Secret", &label(it), false);
                        divider(ui);
                        field(ui, "Collection", &collection(inv, it.collection), false);
                        divider(ui);
                        field(ui, "Item", &short(&it.id), true);
                    });
                    let delete = matches!(self, Self::Delete { .. });
                    info(
                        ui,
                        if delete {
                            "This permanently removes the secret, its lookup connections and item permissions. Apps may retain copies."
                        } else {
                            "Show this value for 15 seconds. The vault records this read. Anyone looking at the screen can see it."
                        },
                    );
                    let r = actions(ui);
                    if Button::new("Cancel").left(ui, r) {
                        action = Some(Message::Cancel)
                    }
                    if delete {
                        if Button::new("Delete secret").kind(Kind::Danger).right(ui, r) {
                            action = Some(Message::ConfirmDelete)
                        }
                    } else if Button::primary("Show secret").right(ui, r) {
                        action = Some(Message::ConfirmReveal)
                    }
                }
                Self::Visible { value, until, .. } => {
                    if ctx.input(|i| i.focused) && Instant::now() < *until {
                        card(ui, |ui| paint_value(ui, value.expose()));
                        ui.add_space(10.);
                        paragraph(
                            ui,
                            "Clipboard history may keep a copy after this window hides the value.",
                        );
                        let r = actions(ui);
                        let left = until
                            .saturating_duration_since(Instant::now())
                            .as_secs_f32()
                            .ceil();
                        put(
                            ui,
                            r,
                            Align::LEFT,
                            mono(format!("Hiding in {left}s"), colors(ui).muted),
                        );
                        if let Ok(text) = std::str::from_utf8(value.expose())
                            && text.len() <= vault_prompt::field::LIMIT
                            && Button::new("Copy value").right(ui, slice(r, 0., 80.))
                        {
                            ctx.copy_text(text.to_owned());
                            action = Some(Message::Cancel);
                        }
                        if Button::primary("Hide").right(ui, r) {
                            action = Some(Message::Cancel)
                        }
                    } else {
                        action = Some(Message::Cancel)
                    }
                }
                Self::Flow(f) => f.show(ui, d, &mut action),
                Self::Connection(c) => c.show(ui, d, &mut action),
                Self::Access(id) => {
                    if let Some(it) = inv.item(*id) {
                        Self::access(&mut action, ui, d, it)
                    }
                }
                Self::Check(c) => c.check(&mut action, ui, d, !busy && error.is_empty()),
            }
        });
        if close { Some(Message::Cancel) } else { action }
    }
}

// Keep a revealed value out of the text editor, undo history, accessibility
// text and whole-string galley cache. Only individual glyphs go to the painter.
fn paint_value(ui: &mut Ui, bytes: &[u8]) {
    let Ok(value) = std::str::from_utf8(bytes) else {
        paragraph(ui, "This item contains binary data.");
        return;
    };
    if bytes.len() > vault_prompt::field::LIMIT {
        paragraph(ui, "This item is too large to display here.");
        return;
    }
    let ink = colors(ui).fg;
    let font = egui::FontId::monospace(16.);
    let columns = ((ui.available_width() - 32.) / 10.).max(1.) as usize;
    ui.add_space(14.);
    for line in value.split('\n') {
        let mut row = band(ui, 22.);
        for (i, c) in line.chars().enumerate() {
            let col = i % columns;
            if i > 0 && col == 0 {
                row = band(ui, 22.)
            }
            ui.painter_at(row).text(
                row.left_center() + vec2(16. + col as f32 * 10., 0.),
                egui::Align2::LEFT_CENTER,
                c,
                font.clone(),
                ink,
            );
        }
    }
    ui.add_space(14.);
}

impl Form {
    fn save_actions(&self, ui: &mut Ui, name: &str, action: &mut Option<Message>) {
        let r = actions(ui);
        let save = Button::primary(name).enabled(self.ready());
        if matches!(self.destination, Destination::Edit(_))
            && Button::new("Delete").kind(Kind::Danger).left(ui, r)
        {
            *action = Some(Message::Delete);
        }
        if Button::new("Cancel").right(ui, slice(r, 0., save.width(ui) + 8.)) {
            *action = Some(Message::Cancel)
        }
        if save.right(ui, r) {
            *action = Some(Message::Save)
        }
    }

    fn create(&mut self, ui: &mut Ui, inv: &Inventory, action: &mut Option<Message>) {
        let kinds = [SecretKind::Password, SecretKind::Token, SecretKind::Note];
        let mut index = kinds.iter().position(|k| *k == self.kind).unwrap_or(1);
        ui.add_enabled_ui(self.secret.is_empty() && self.detail.is_empty(), |ui| {
            segment(
                ui,
                &[
                    (Icon::Key, "Password"),
                    (Icon::Token, "API token"),
                    (Icon::Note, "Secure note"),
                ],
                &mut index,
            )
        });
        self.change_kind(kinds[index]);
        self.name_field(ui);
        ui.add_space(15.);
        let r = band(ui, 64.);
        let dest = if let Some((_, title)) = self.kind.detail() {
            let mut left = ui.new_child(UiBuilder::new().max_rect(slice(r, 0., 146.)));
            caption(&mut left, title);
            let field = band(&mut left, FIELD_HEIGHT);
            input(&mut left, field, &mut self.detail, "", false);
            end(r, 132.)
        } else {
            r
        };
        let mut right = ui.new_child(UiBuilder::new().max_rect(dest));
        caption(&mut right, "Collection");
        if let Destination::New(col) = &mut self.destination {
            select(
                &mut right,
                "collection",
                col,
                inv.collections
                    .iter()
                    .map(|c| (Some(c.id), collection(inv, c.id))),
            );
        }
        self.value_field(
            ui,
            match self.kind {
                SecretKind::Token => "Token",
                SecretKind::Note => "Note (masked, Enter adds a line)",
                _ => "Password",
            },
        );
        ui.add_space(15.);
        paragraph(
            ui,
            "Creating a secret grants no new app access. Existing policy still applies.",
        );
        self.save_actions(ui, "Create secret", action);
    }

    fn name_field(&mut self, ui: &mut Ui) {
        ui.add_space(15.);
        caption(ui, "Name");
        let r = band(ui, FIELD_HEIGHT);
        input(ui, r, &mut self.label, "Repository token", false);
    }

    fn value_field(&mut self, ui: &mut Ui, title: &str) {
        let p = colors(ui);
        ui.add_space(15.);
        caption(ui, title);
        let mut style = Palette::of(ui);
        style.well = p.input;
        style.border = p.line;
        style.text = p.fg;
        style.accent = p.accent;
        self.secret.show(ui, style, ui.is_enabled(), "Secret value");
        if self.secret.filtered() {
            message(
                ui,
                if self.kind == SecretKind::Note {
                    "Use up to 1024 bytes of text and line breaks."
                } else {
                    "Enter a single line up to 1024 bytes."
                },
            );
            let r = band(ui, 28.);
            if Button::link("Clear value").right(ui, r) {
                self.secret.clear()
            }
        }
    }

    fn edit_view(
        &mut self,
        ui: &mut Ui,
        d: &Snapshot,
        inv: &Inventory,
        it: &VisibleItem,
        action: &mut Option<Message>,
    ) {
        let (_, ty) = kind(it);
        paragraph(
            ui,
            format!(
                "{ty} / {} / {}",
                collection(inv, it.collection),
                short(&it.id)
            ),
        );
        self.name_field(ui);
        if let Some((_, title)) = self.kind.detail() {
            ui.add_space(15.);
            caption(ui, title);
            let r = band(ui, FIELD_HEIGHT);
            input(ui, r, &mut self.detail, "", false);
        }
        self.value_field(
            ui,
            if self.kind == SecretKind::Token {
                "New token (optional)"
            } else {
                "Replacement value (optional)"
            },
        );
        let replace = !self.secret.is_empty();
        if replace {
            ui.add_space(18.);
            divider(ui);
            heading(ui, "Who can read the new value?");
            paragraph(
                ui,
                "Replacing the value removes item permissions. Keep only the read grants you select.",
            );
            if d.status.mode == Mode::System {
                info(ui, "In system mode, approve access on the next request.");
            } else {
                for g in d.grants.iter().filter(|g| {
                    g.object == ObjectMatch::Item(it.id)
                        && g.ops == Ops::READ
                        && !matches!(g.subject, SubjectMatch::Instance(_))
                        && covers(it, g, vaultd_proto::Op::Read)
                }) {
                    ui.add_space(10.);
                    card(ui, |ui| {
                        let r = band(ui, 62.).shrink2(vec2(12., 0.));
                        mark(ui, start(r, 32.).center(), Mark::App(&g.subject), 32.);
                        pair(
                            ui,
                            slice(r, 44., 32.),
                            &app_name(&g.subject),
                            &format!("Read only / {}", period(Some(g.lifetime))),
                        );
                        let mut keep = self.keep.contains(&g.id);
                        if ui
                            .put(end(r, 24.), egui::Checkbox::without_text(&mut keep))
                            .changed()
                        {
                            if keep {
                                self.keep.insert(g.id);
                            } else {
                                self.keep.remove(&g.id);
                            }
                        }
                        divider(ui);
                        field(ui, "Executable", &path(&g.subject), true);
                        if let SubjectMatch::Digest { sha256, .. } = &g.subject {
                            divider(ui);
                            field(ui, "SHA-256", sha256, true)
                        }
                    });
                }
            }
            ui.add_space(14.);
            paragraph(
                ui,
                "Collection policy still applies. Revoke the old credential at its issuer.",
            );
        } else {
            self.keep.clear();
            ui.add_space(14.);
            paragraph(
                ui,
                "Leave the value empty to keep the current secret and its permissions.",
            );
        }
        self.save_actions(
            ui,
            if replace {
                "Replace secret"
            } else {
                "Save changes"
            },
            action,
        )
    }
}
