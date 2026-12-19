use super::*;

fn secret_row(ui: &mut Ui, inv: &Inventory, it: &VisibleItem, action: &str) -> bool {
    row(
        ui,
        kind(it).0.into(),
        &label(it),
        &format!("{} / {}", collection(inv, it.collection), short(&it.id)),
        action,
    )
}

fn app_row(ui: &mut Ui, app: &SubjectMatch, missing: bool) {
    let p = colors(ui);
    let r = band(ui, 64.).shrink2(vec2(14., 0.));
    mark(ui, start(r, 32.).center(), Mark::App(app), 32.);
    let body = slice(r, 44., if missing { 94. } else { 0. });
    let exe = path(app);
    let full = measured(ui, mono(&exe, p.muted)) > body.width();
    pair(
        ui,
        body,
        &app_name(app),
        if full { "See identity below" } else { &exe },
    );
    if missing {
        let pill = Rect::from_center_size(end(r, 75.).center(), vec2(75., 25.));
        ui.painter().rect(
            pill,
            6,
            p.raise,
            Stroke::new(1., p.line),
            StrokeKind::Inside,
        );
        put(
            ui,
            pill,
            Align::Center,
            text(ui, "No match", 12., 520, p.sub),
        );
    }
    if full {
        divider(ui);
        field(ui, "Executable", &exe, true)
    }
    if let SubjectMatch::Digest { sha256, .. } = app {
        divider(ui);
        field(ui, "SHA-256", sha256, true)
    }
}

fn attrs(ui: &mut Ui, inv: &Inventory, q: &Lookup) {
    card(ui, |ui| {
        for (i, (k, v)) in q.attrs.iter().enumerate() {
            if i > 0 {
                divider(ui)
            }
            let value = if v.is_empty() {
                "\"\"".into()
            } else if v.trim() != v {
                format!("\"{}\"", safe(v))
            } else {
                safe(v)
            };
            field(ui, &safe(k), &value, true);
        }
        divider(ui);
        let scope = q
            .collection
            .map(|id| {
                let title = collection(inv, id);
                if inv
                    .collections
                    .iter()
                    .filter(|c| c.label.as_ref().is_some_and(|s| safe(s) == title))
                    .count()
                    > 1
                {
                    format!("{title} / {}", short(&id))
                } else {
                    title
                }
            })
            .unwrap_or_else(|| "Any".into());
        field(ui, "Collection", &scope, false);
    });
}

fn summary(ui: &mut Ui, inv: &Inventory, q: &Lookup, it: &VisibleItem) {
    card(ui, |ui| {
        app_row(ui, &q.subject, false);
        divider(ui);
        secret_row(ui, inv, it, "");
    });
}

impl Flow {
    pub(super) fn show(&mut self, ui: &mut Ui, d: &Snapshot, action: &mut Option<Message>) {
        let inv = &d.inventory;
        let l = &d.lookups;
        let Some(it) = inv.item(self.target.id) else {
            return;
        };
        match &mut self.step {
            Step::App => self.application(ui, inv, d, it, action),
            Step::Listen(obs) => Self::listen(ui, inv, it, l, obs, action),
            Step::Choose(obs) => Self::choose(ui, inv, l, *obs, action),
            Step::Review { observation, read } => {
                if let Some(q) = l.observed.iter().find(|q| q.id == *observation) {
                    Self::review(ui, d, it, q, read, action);
                } else {
                    paragraph(ui, "This request expired. Detect the lookup again.");
                    let r = actions(ui);
                    if Button::primary("Detect again").right(ui, r) {
                        *action = Some(Message::Detect)
                    }
                }
            }
        }
    }

    fn application(
        &mut self,
        ui: &mut Ui,
        inv: &Inventory,
        d: &Snapshot,
        it: &VisibleItem,
        action: &mut Option<Message>,
    ) {
        steps(ui, 1);
        card(ui, |ui| {
            secret_row(ui, inv, it, "");
        });
        ui.add_space(18.);
        caption(ui, "Application");
        let r = band(ui, FIELD_HEIGHT);
        input(ui, r, &mut self.exe, "Program name or absolute path", false);
        let known = apps(d);
        let matches = known
            .iter()
            .filter(|a| a.client.is_none() && !vaultd_proto::application::broker(&a.holder))
            .map(|a| &a.holder)
            .filter(|a| {
                matches!(
                    a,
                    SubjectMatch::Package { .. } | SubjectMatch::Digest { .. }
                ) && format!("{} {}", app_name(a), path(a))
                    .to_lowercase()
                    .contains(&self.exe.to_lowercase())
            })
            .take(4)
            .collect::<Vec<_>>();
        if !matches.is_empty() {
            ui.add_space(12.);
            card(ui, |ui| {
                for (i, app) in matches.iter().enumerate() {
                    if i > 0 {
                        divider(ui)
                    }
                    if row(ui, Mark::App(app), &app_name(app), &path(app), "Choose") {
                        self.exe = match app {
                            SubjectMatch::Package { exe, .. }
                            | SubjectMatch::Digest { exe, .. } => exe.clone(),
                            _ => String::new(),
                        }
                    }
                }
            });
        }
        info(
            ui,
            "For 60 seconds, vaultd will listen for unmatched searches from this executable. You start the app yourself.",
        );
        let r = actions(ui);
        if Button::new("Finish later").left(ui, r) {
            *action = Some(Message::Cancel)
        }
        if Button::primary("Detect lookup")
            .enabled(!self.exe.trim().is_empty())
            .right(ui, r)
        {
            *action = Some(Message::Detect)
        }
    }

    fn listen(
        ui: &mut Ui,
        inv: &Inventory,
        it: &VisibleItem,
        l: &LookupStatus,
        obs: &mut Option<Id>,
        action: &mut Option<Message>,
    ) {
        let p = colors(ui);
        steps(ui, 2);
        if l.observed.is_empty() {
            if l.remaining > 0
                && let Some(app) = &l.listening
            {
                let b = band(ui, 100.);
                let center = b.center();
                ui.painter()
                    .circle_stroke(center, 40., Stroke::new(3., p.line));
                let arc = (0..=96)
                    .map(|k| {
                        let angle = std::f32::consts::TAU
                            * (l.remaining as f32 / 60. * k as f32 / 96. - 0.25);
                        center + egui::Vec2::angled(angle) * 40.
                    })
                    .collect();
                ui.painter()
                    .add(egui::Shape::line(arc, Stroke::new(3., p.accent)));
                mark(ui, center, Mark::App(app), 46.);
                let r = band(ui, 28.);
                put(
                    ui,
                    r,
                    Align::Center,
                    mono(
                        format!("{:02}:{:02}", l.remaining / 60, l.remaining % 60),
                        p.accent,
                    ),
                );
                let r = band(ui, 37.);
                put(
                    ui,
                    r,
                    Align::Center,
                    bold(ui, format!("Listening for {}", app_name(app)), 18.),
                );
                ui.add_space(8.);
                card(ui, |ui| field(ui, "Executable", &path(app), true));
                ui.add_space(16.);
                paragraph(
                    ui,
                    "Request a credential in the other application now. Avoid actions that create or replace credentials.",
                );
            } else {
                paragraph(
                    ui,
                    "No unmatched search appeared. The application may have a saved login, use a helper or read a token from its environment.",
                );
            }
            let r = actions(ui);
            if Button::new(if l.remaining > 0 {
                "Stop listening"
            } else {
                "Back"
            })
            .left(ui, r)
            {
                *action = Some(Message::Stop)
            }
            if l.remaining == 0 && Button::primary("Try again").right(ui, r) {
                *action = Some(Message::Detect)
            }
            return;
        }
        if l.observed.len() > 1 {
            select(
                ui,
                "observations",
                obs,
                l.observed
                    .iter()
                    .enumerate()
                    .map(|(i, q)| (Some(q.id), format!("Request {} / {}", i + 1, short(&q.id)))),
            );
            ui.add_space(12.);
        }
        let Some(q) = l.observed.iter().find(|q| Some(q.id) == *obs) else {
            paragraph(ui, "This observation expired.");
            return;
        };
        card(ui, |ui| app_row(ui, &q.subject, true));
        let r = heading(ui, "Requested attributes");
        put(
            ui,
            r,
            Align::RIGHT,
            text(ui, "Secret Service", CAPTION, 400, p.muted),
        );
        attrs(ui, inv, q);
        if let Some((key, _)) = q.attrs.iter().find(|(_, v)| v.is_empty()) {
            ui.add_space(12.);
            paragraph(
                ui,
                format!(
                    "The app sent an empty {}. It is part of this exact lookup.",
                    safe(key)
                ),
            );
        }
        heading(ui, "Selected secret");
        card(ui, |ui| {
            if secret_row(ui, inv, it, "Change") {
                *action = Some(Message::Choose)
            }
        });
        let fits = q.collection.is_none_or(|id| id == it.collection);
        if fits {
            info(
                ui,
                "No secret was released. Connect the lookup, then retry the request.",
            )
        } else {
            message(ui, "Choose a secret in the requested collection.")
        }
        let r = actions(ui);
        if Button::new("Detect again").left(ui, r) {
            *action = Some(Message::Detect)
        }
        if Button::primary("Review connection")
            .enabled(fits)
            .right(ui, r)
        {
            *action = Some(Message::Review)
        }
    }

    fn choose(
        ui: &mut Ui,
        inv: &Inventory,
        l: &LookupStatus,
        obs: Id,
        action: &mut Option<Message>,
    ) {
        let Some(q) = l.observed.iter().find(|q| obs == q.id) else {
            paragraph(ui, "This observation expired.");
            return;
        };
        card(ui, |ui| app_row(ui, &q.subject, false));
        heading(ui, "My secrets");
        let mut options = inv
            .items
            .iter()
            .filter(|i| personal(i) && q.collection.is_none_or(|c| i.collection == c))
            .peekable();
        if options.peek().is_none() {
            paragraph(ui, "No personal secrets in this collection.")
        } else {
            card(ui, |ui| {
                for (i, it) in options.enumerate() {
                    if i > 0 {
                        divider(ui)
                    }
                    if secret_row(ui, inv, it, "Select") {
                        *action = Some(Message::Select(it.id))
                    }
                }
            });
        }
        let r = actions(ui);
        if Button::new("Back").left(ui, r) {
            *action = Some(Message::Back)
        }
    }

    fn review(
        ui: &mut Ui,
        d: &Snapshot,
        it: &VisibleItem,
        q: &Lookup,
        read: &mut Option<Lifetime>,
        action: &mut Option<Message>,
    ) {
        let inv = &d.inventory;
        steps(ui, 3);
        summary(ui, inv, q, it);
        heading(ui, "Match this exact request");
        attrs(ui, inv, q);
        permission(read, ui, d, matching(d, it, q));
        info(
            ui,
            "The lookup stays connected after access ends. Read access covers this item through any request from this app. No edits or deletion.",
        );
        let r = actions(ui);
        if Button::new("Back").left(ui, r) {
            *action = Some(Message::Back)
        }
        if Button::primary("Connect").right(ui, r) {
            *action = Some(Message::Connect);
        }
    }
}

fn permission(
    read: &mut Option<Lifetime>,
    ui: &mut Ui,
    d: &Snapshot,
    existing: Option<&GrantInfo>,
) {
    ui.add_space(15.);
    caption(ui, "Read access");
    if let Some(g) = existing {
        *read = None;
        paragraph(
            ui,
            format!("Matching grant on record. {}", period(Some(g.lifetime))),
        );
    } else if d.status.mode == Mode::System {
        *read = None;
        paragraph(
            ui,
            "System mode requires an administrator for advance grants. Approve access on retry if prompted.",
        );
    } else {
        select(
            ui,
            "lifetime",
            read,
            [
                Some(Lifetime::Once),
                Some(Lifetime::Session),
                Some(Lifetime::Persistent),
                None,
            ]
            .map(|v| (v, period(v).into())),
        );
        ui.add_space(7.);
        paragraph(
            ui,
            match *read {
                Some(Lifetime::Once) => "Access ends after one read or when the vault locks.",
                Some(Lifetime::Session) => "Allow repeated reads until the vault locks.",
                Some(Lifetime::Persistent) => "Allow repeated reads across sessions until revoked.",
                _ => "No new grant. Vault policy may require approval on retry.",
            },
        );
    }
}

impl Connection {
    pub(super) fn show(&mut self, ui: &mut Ui, d: &Snapshot, action: &mut Option<Message>) {
        let inv = &d.inventory;
        let Some(c) = d
            .lookups
            .connections
            .iter()
            .find(|c| c.lookup.id == self.id)
        else {
            return;
        };
        let q = &c.lookup;
        let id = q.id;
        let item = inv.items.iter().find(|i| i.id == c.item);
        let grant = item.and_then(|i| matching(d, i, q));
        let removable = removable(d, c);
        let app = app_name(&q.subject);
        let name = item.map(label).unwrap_or_else(|| short(&c.item));
        let state = grant.map_or("No grant / policy applies", |g| period(Some(g.lifetime)));
        let released = self.released(d);
        if let ConnectionView::Test { matches, .. } = self.view {
            steps(ui, if released { 5 } else { 4 });
            if released {
                let b = band(ui, 51.);
                mark(ui, b.center(), Icon::Check.into(), 46.);
                let b = band(ui, 37.);
                put(
                    ui,
                    b,
                    Align::Center,
                    bold(ui, format!("{app} received the secret"), TITLE),
                );
                ui.add_space(14.);
            }
            card(ui, |ui| {
                row(
                    ui,
                    Icon::Check.into(),
                    &format!("{app} connected"),
                    &name,
                    "",
                );
                divider(ui);
                let access = if grant.is_some() {
                    "Read grant recorded"
                } else if released {
                    "Current read access"
                } else {
                    "Approval may be required"
                };
                row(
                    ui,
                    if grant.is_some() {
                        Icon::Check
                    } else {
                        Icon::History
                    }
                    .into(),
                    access,
                    state,
                    "",
                );
                divider(ui);
                if let Some(t) = c.last_release.filter(|_| released) {
                    row(
                        ui,
                        Icon::Check.into(),
                        &format!("Last released at {}", clock(t)),
                        &format!("Matches: {} / Releases: {}", c.matches, c.releases),
                        "",
                    );
                } else {
                    row(
                        ui,
                        Icon::History.into(),
                        "Waiting for a read",
                        if c.matches <= matches {
                            "Waiting for the app to repeat this lookup."
                        } else {
                            "Lookup matched. No value has been released."
                        },
                        "",
                    );
                }
            });
            if c.conflict {
                message(
                    ui,
                    "A stored credential conflicts with this lookup. Resolve the duplicate before retrying.",
                )
            } else if released {
                info(
                    ui,
                    "vaultd confirmed delivery. Only the service can confirm sign-in.",
                )
            } else {
                info(
                    ui,
                    "Retry the original action in the application. This window updates automatically.",
                )
            }
            let r = actions(ui);
            if Button::new("Manage connection").left(ui, r) {
                *action = Some(Message::Manage(id))
            }
            if Button::primary(if released {
                "View secret"
            } else {
                "Finish later"
            })
            .right(ui, r)
            {
                *action = Some(Message::ViewItem(Section::Secrets, c.item))
            }
            return;
        }
        if let Some(it) = item {
            summary(ui, inv, q, it)
        } else {
            card(ui, |ui| app_row(ui, &q.subject, false))
        }
        if let ConnectionView::Disconnect { revoke } = &mut self.view {
            ui.add_space(14.);
            paragraph(
                ui,
                "The secret stays in your vault. Copies the app already has cannot be retrieved.",
            );
            if let Some(g) = removable {
                ui.add_space(12.);
                let mut selected = *revoke == Some(g.id);
                if ui
                    .checkbox(&mut selected, "Also revoke this item's read grant")
                    .changed()
                {
                    *revoke = selected.then_some(g.id);
                }
            }
            let r = actions(ui);
            if Button::new("Cancel").left(ui, r) {
                *action = Some(Message::Manage(id))
            }
            if Button::new("Disconnect").kind(Kind::Danger).right(ui, r) {
                *action = Some(Message::ConfirmDisconnect)
            }
            return;
        }
        heading(ui, "Exact lookup");
        attrs(ui, inv, q);
        if let ConnectionView::Grant { read, .. } = &mut self.view {
            permission(read, ui, d, grant);
            info(
                ui,
                "Read access covers this item, including other ways this app requests it.",
            );
            let r = actions(ui);
            if Button::new("Back").left(ui, r) {
                *action = Some(Message::Manage(id))
            }
            if Button::primary("Grant read access")
                .enabled(read.is_some())
                .right(ui, r)
            {
                *action = Some(Message::ConfirmGrant)
            }
            return;
        }
        let r = heading(ui, "Read access");
        if removable.is_some()
            && Button::link("Revoke read permission").right(ui, r)
            && let Some(g) = removable
        {
            *action = Some(Message::Revoke(g.id))
        }
        if grant.is_none()
            && inv.target(c.item).is_some()
            && d.status.mode != Mode::System
            && Button::link("Grant access").right(ui, r)
        {
            *action = Some(Message::Grant);
        }
        card(ui, |ui| {
            field(ui, "Permission", state, false);
            divider(ui);
            field(
                ui,
                "Last release",
                &c.last_release
                    .map(clock)
                    .unwrap_or_else(|| "No reads this session".into()),
                false,
            );
        });
        if c.conflict {
            message(ui, "A stored credential conflicts with this lookup.")
        }
        let r = actions(ui);
        if Button::new("Disconnect").kind(Kind::Danger).left(ui, r) {
            *action = Some(Message::Disconnect)
        }
        if Button::primary("Test connection").right(ui, r) {
            *action = Some(Message::Test)
        }
    }
}
