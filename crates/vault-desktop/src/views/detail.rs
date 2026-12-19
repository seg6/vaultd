use super::*;

fn activity<'a>(ui: &mut Ui, entries: impl Iterator<Item = &'a AuditEntry>, max: usize) {
    let p = colors(ui);
    let mut list = entries.take(max).peekable();
    if list.peek().is_none() {
        paragraph(ui, "No matching events in recent activity.");
        return;
    }
    card(ui, |ui| {
        for (i, e) in list.enumerate() {
            if i != 0 {
                divider(ui)
            }
            let r = &e.record;
            let source = safe(&vaultd_proto::application::actor_name(r));
            let denied = matches!(r.outcome.as_str(), "denied" | "failed" | "dismissed");
            let title = match (r.event.as_str(), r.outcome.as_str()) {
                ("GetSecret", "released") => format!("{source} read the item"),
                (_, "denied") => format!("{source} was denied access"),
                ("CreatePersonal", "ok") => "You created the secret".into(),
                ("EditPersonal", "ok") => "You edited the secret".into(),
                ("ConnectLookup", "ok") => "You connected a lookup".into(),
                ("DisconnectLookup", "ok") => "You disconnected a lookup".into(),
                ("GrantLookup", "ok") => "You granted read access".into(),
                ("RevokeGrant", "ok") => "You revoked a permission".into(),
                _ => format!(
                    "{source} / {} / {}",
                    safe(&shown::event(r)),
                    safe(&shown::outcome(r))
                ),
            };
            let detail = r
                .items
                .first()
                .map(|id| {
                    e.labels
                        .get(id)
                        .map(|s| safe(s))
                        .unwrap_or_else(|| short(id))
                })
                .unwrap_or_else(|| format!("Event {}", e.seq));
            let b = band(ui, 64.).shrink2(vec2(17., 0.));
            mark(
                ui,
                start(b, 28.).center(),
                if denied {
                    Icon::Denied
                } else if shown::outcome(r) == "ok" {
                    Icon::Check
                } else {
                    Icon::History
                }
                .into(),
                28.,
            );
            pair(ui, slice(b, 40., 80.), &title, &detail);
            put(
                ui,
                end(b, 72.),
                Align::RIGHT,
                text(ui, clock(e.ts), CAPTION, 400, p.muted),
            );
        }
    });
}

fn grant_name(g: &GrantInfo) -> String {
    let ops = if g.ops == Ops::READ {
        "Read only".into()
    } else {
        g.ops
            .list()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!("{ops} / {}", period(Some(g.lifetime)))
}

fn hero(
    ui: &mut Ui,
    pic: Mark<'_>,
    name: &str,
    sub: &str,
    buttons: &[Button<'_>],
) -> Option<usize> {
    let p = colors(ui);
    ui.add_space(32.);
    let r = band(ui, 53.);
    mark(ui, start(r, 53.).center(), pic, 53.);
    let width: f32 = buttons.iter().map(|b| b.width(ui) + 8.).sum();
    let wrap = r.width() - width < 230.;
    let copy = slice(r, 70., if wrap { 0. } else { width });
    put(
        ui,
        copy.translate(vec2(0., -11.)),
        Align::LEFT,
        text(ui, name, HERO, 690, p.fg),
    );
    put(
        ui,
        copy.translate(vec2(0., 16.)),
        Align::LEFT,
        text(ui, sub, SMALL, 400, p.sub),
    );
    ui.interact(copy, ui.next_auto_id(), egui::Sense::hover())
        .on_hover_text(format!("{name}\n{sub}"));
    ui.skip_ahead_auto_ids(1);
    let mut space = if wrap {
        ui.add_space(14.);
        band(ui, 36.)
    } else {
        r.shrink2(vec2(0., 8.5))
    };
    let mut out = None;
    for (i, btn) in buttons.iter().enumerate().rev() {
        if btn.right(ui, space) {
            out = Some(i)
        }
        space = slice(space, 0., btn.width(ui) + 8.);
    }
    ui.add_space(26.);
    out
}

impl Browser<'_> {
    pub(super) fn details(&mut self, ui: &mut Ui, inv: &Inventory, d: &Snapshot, l: &LookupStatus) {
        let p = colors(ui);
        let it = inv.items.iter().find(|it| Some(it.id) == self.nav.selected);
        if self.nav.section == Section::Apps {
            if let Some(a) = self.nav.app.clone() {
                self.application_detail(ui, inv, d, l, &a);
                return;
            }
        } else if let Some(it) = it {
            let m = &it.meta;
            let (pic, ty) = kind(it);
            let acts = [
                Button::new("Edit").icon(Icon::Edit),
                Button::primary("Use with").icon(Icon::Share),
            ];
            let clicked = hero(
                ui,
                pic.into(),
                &label(it),
                &format!("{ty} / {}", collection(inv, it.collection)),
                if personal(it) { &acts } else { &[] },
            );
            match clicked {
                Some(0) => self.emit(Message::Edit(it.id)),
                Some(1) => self.emit(Message::Use(it.id)),
                _ => {}
            }
            tabs(ui, &["Overview", "Activity"], &mut self.nav.tab);
            if self.nav.tab == 0 {
                let r = section(ui, "Details");
                put(ui, r, Align::RIGHT, mono(short(&it.id), p.muted));
                card(ui, |ui| {
                    for (k, name) in [
                        ("vaultd:service", "Service"),
                        ("vaultd:username", "Username"),
                    ] {
                        if let Some(v) = m.attrs.get(k) {
                            field(ui, name, &safe(v), false);
                            divider(ui)
                        }
                    }
                    let r = band(ui, 45.).shrink2(vec2(17., 0.));
                    let title = if pic == Icon::Token { "Token" } else { "Value" };
                    put(ui, r, Align::LEFT, text(ui, title, SMALL, 400, p.sub));
                    let reveal = personal(it);
                    if reveal && Button::link("Reveal").right(ui, r) {
                        self.emit(Message::Reveal(it.id))
                    }
                    put(
                        ui,
                        slice(r, 64., if reveal { 75. } else { 0. }),
                        Align::RIGHT,
                        mono("************", p.fg),
                    );
                    divider(ui);
                    let owner = owner_label(it);
                    field(ui, "Owner", &owner, false);
                    if let Some(creator) = &m.creator {
                        divider(ui);
                        field(ui, "Created by", &app_name(creator), false);
                    }
                    if let Some(writer) = &m.written
                        && !personal(it)
                    {
                        divider(ui);
                        field(ui, "Last written by", &app_name(&writer.by), false);
                    }
                });
                let r = section(ui, "Shared with");
                if Button::link("Check access").icon(Icon::Shield).right(ui, r) {
                    self.emit(Message::Access(it.id))
                }
                let mut grants = grants_for(it, d).peekable();
                if grants.peek().is_some() {
                    card(ui, |ui| {
                        for (i, g) in grants.enumerate() {
                            if i > 0 {
                                divider(ui)
                            }
                            if row(
                                ui,
                                Mark::App(&g.subject),
                                &app_name(&g.subject),
                                &grant_name(g),
                                "Manage",
                            ) {
                                self.emit(Message::Access(it.id))
                            }
                        }
                    })
                } else {
                    paragraph(ui, "No current read grants. Vault policy still applies.")
                }
                self.connected(ui, inv, l, |c| c.item == it.id);
                let r = section(ui, "Recent activity");
                if Button::link("View all").right(ui, r) {
                    self.nav.tab = 1;
                    self.emit(Message::Refresh)
                }
            } else {
                section(ui, "Recent activity");
            }
            activity(
                ui,
                d.activity
                    .iter()
                    .filter(|e| e.record.items.contains(&it.id)),
                if self.nav.tab == 0 { 1 } else { 80 },
            );
            return;
        }
        let empty = self.nav.query.is_empty() && !self.nav.filter;
        ui.add_space((ui.available_height() * 0.32).clamp(60., 240.));
        let r = band(ui, 55.);
        mark(
            ui,
            r.center(),
            if self.nav.section == Section::Apps {
                Icon::Apps
            } else {
                Icon::Key
            }
            .into(),
            52.,
        );
        ui.add_space(12.);
        let r = band(ui, 36.);
        put(
            ui,
            r,
            Align::Center,
            bold(
                ui,
                if !empty {
                    "No results"
                } else if self.nav.section == Section::Secrets {
                    "Your personal vault"
                } else if self.nav.section == Section::Apps {
                    "No applications yet"
                } else {
                    "No items yet"
                },
                TITLE,
            ),
        );
        let r = band(ui, 26.);
        let detail = if !empty {
            "Try another search or clear the filter."
        } else if self.nav.section == Section::Secrets {
            "Save a password, token or secure note."
        } else {
            "Stored items and permissions will appear here."
        };
        put(ui, r, Align::Center, text(ui, detail, SMALL, 400, p.sub));
    }

    fn connected(
        &mut self,
        ui: &mut Ui,
        inv: &Inventory,
        l: &LookupStatus,
        include: impl Fn(&ConnectionInfo) -> bool,
    ) {
        let mut routes = l.connections.iter().filter(|c| include(c)).peekable();
        if routes.peek().is_none() {
            return;
        }
        section(ui, "Connected lookups");
        card(ui, |ui| {
            for (i, c) in routes.enumerate() {
                if i > 0 {
                    divider(ui)
                }
                let name = inv
                    .items
                    .iter()
                    .find(|it| it.id == c.item)
                    .map(label)
                    .unwrap_or_else(|| short(&c.item));
                let summary = c
                    .lookup
                    .attrs
                    .get("service")
                    .map(|v| safe(v))
                    .unwrap_or_else(|| short(&c.lookup.id));
                if row(
                    ui,
                    Mark::App(&c.lookup.subject),
                    &app_name(&c.lookup.subject),
                    &format!("{summary} / {name}"),
                    "Manage",
                ) {
                    self.emit(Message::Manage(c.lookup.id))
                }
            }
        });
    }

    fn application_detail(
        &mut self,
        ui: &mut Ui,
        inv: &Inventory,
        d: &Snapshot,
        l: &LookupStatus,
        app: &vaultd_proto::application::Application,
    ) {
        let a = &app.holder;
        let Some(group) = d.applications.get(app) else {
            return;
        };
        if hero(
            ui,
            Mark::Application(app),
            &safe(&group.name),
            &app.client
                .as_ref()
                .map(|id| safe(id))
                .unwrap_or_else(|| path(a)),
            &[Button::primary("Check access").icon(Icon::Shield)],
        )
        .is_some()
        {
            self.emit(Message::Check(app.clone()));
        }
        tabs(
            ui,
            &["Overview", "Permissions", "Lookups", "Activity"],
            &mut self.nav.tab,
        );
        match self.nav.tab {
            0 => {
                section(ui, "Identity");
                card(ui, |ui| {
                    if let Some(id) = &app.client {
                        field(ui, "App ID", &safe(id), false);
                        field(ui, "Source", app.source.label(), false);
                        divider(ui);
                    }
                    match a {
                        SubjectMatch::Package { name, .. } => {
                            field(ui, "Package", &safe(name), false)
                        }
                        SubjectMatch::Digest { sha256, .. } => field(ui, "SHA-256", sha256, true),
                        SubjectMatch::Sandbox { engine, .. } => {
                            field(ui, "Sandbox", &safe(engine), false)
                        }
                        SubjectMatch::Instance(i) => field(ui, "Process", &i.to_string(), false),
                    }
                    divider(ui);
                    field(
                        ui,
                        if app.client.is_some() {
                            "Key holder"
                        } else {
                            "Identity"
                        },
                        &path(a),
                        true,
                    );
                });
                section(
                    ui,
                    if app.client.is_some() {
                        "Portal keys"
                    } else {
                        "Owned items"
                    },
                );
                let mut owned = inv
                    .items
                    .iter()
                    .filter(|i| group.items.contains(&i.id))
                    .peekable();
                if owned.peek().is_none() {
                    paragraph(ui, "No items owned by this application.")
                } else {
                    card(ui, |ui| {
                        for (i, it) in owned.enumerate() {
                            if i > 0 {
                                divider(ui)
                            }
                            let (pic, ty) = kind(it);
                            if row(
                                ui,
                                pic.into(),
                                &label(it),
                                &format!("{ty} / {}", collection(inv, it.collection)),
                                "View",
                            ) {
                                self.emit(Message::ViewItem(Section::All, it.id))
                            }
                        }
                    });
                }
            }
            1 => {
                section(ui, "Recorded permissions");
                let mut grants = d.grants.iter().filter(|g| group.relevant(g)).peekable();
                if grants.peek().is_none() {
                    paragraph(ui, "No permissions recorded.")
                } else {
                    card(ui, |ui| {
                        for (i, g) in grants.enumerate() {
                            if i > 0 {
                                divider(ui)
                            }
                            let name = match g.object {
                                ObjectMatch::Item(id) => {
                                    inv.item(id).map(label).unwrap_or_else(|| short(&id))
                                }
                                ObjectMatch::Collection(id) => {
                                    format!("Collection / {}", collection(inv, id))
                                }
                            };
                            let earlier = match g.object {
                                ObjectMatch::Item(id) if g.ops.read => inv
                                    .item(id)
                                    .is_some_and(|item| !covers(item, g, vaultd_proto::Op::Read)),
                                _ => false,
                            };
                            let description = if earlier {
                                "Earlier value / inactive".into()
                            } else {
                                grant_name(g)
                            };
                            let description = format!("{} / {description}", app_name(&g.subject));
                            if row(
                                ui,
                                Icon::Shield.into(),
                                &name,
                                &description,
                                if !earlier
                                    && g.ops == Ops::READ
                                    && matches!(g.object, ObjectMatch::Item(id) if inv.item(id).is_some())
                                {
                                    "Manage"
                                } else {
                                    ""
                                },
                            ) && let ObjectMatch::Item(id) = g.object
                            {
                                self.emit(Message::Access(id))
                            }
                        }
                    });
                }
                return;
            }
            2 => {
                if app.client.is_some() {
                    paragraph(ui, "Portal keys do not use saved lookups.");
                    return;
                }
                self.connected(ui, inv, l, |c| &c.lookup.subject == a);
                if !l.connections.iter().any(|c| &c.lookup.subject == a) {
                    ui.add_space(25.);
                    paragraph(
                        ui,
                        "No saved lookups. Select a personal secret and choose Use with.",
                    )
                }
                return;
            }
            _ => {}
        }
        section(ui, "Recent activity");
        activity(
            ui,
            d.activity.iter().filter(|e| group.activity(app, e)),
            if self.nav.tab == 0 { 3 } else { 80 },
        );
    }

    pub(super) fn utility(&mut self, ui: &mut Ui, inv: &Inventory, d: &Snapshot, l: &LookupStatus) {
        let title = match self.nav.section {
            Section::Requests => "Requests",
            Section::Activity => "Activity",
            Section::Security => "Security",
            _ => "Settings",
        };
        ui.add_space(28.);
        let r = band(ui, 36.);
        put(ui, r, Align::LEFT, bold(ui, title, HERO));
        if Button::new("Refresh").right(ui, r) {
            self.emit(Message::Refresh)
        }
        ui.add_space(24.);
        match self.nav.section {
            Section::Requests => {
                if d.requests.is_empty() {
                    paragraph(ui, "No pending requests.")
                } else {
                    for req in &d.requests {
                        card(ui, |ui| {
                            row(
                                ui,
                                Icon::Requests.into(),
                                &safe(shown::program(Some(&req.subject))),
                                &safe(&req.subject.exe),
                                "",
                            );
                            for id in &req.item_ids {
                                divider(ui);
                                field(
                                    ui,
                                    "Item",
                                    &inv.items
                                        .iter()
                                        .find(|i| i.id == *id)
                                        .map(label)
                                        .unwrap_or_else(|| short(id)),
                                    false,
                                )
                            }
                            divider(ui);
                            field(
                                ui,
                                "Request",
                                &if req.unlock {
                                    "Unlock".into()
                                } else {
                                    req.ops
                                        .list()
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                },
                                false,
                            );
                        });
                        ui.add_space(12.);
                    }
                    info(ui, "Use the vault approval prompt to answer a request.");
                }
            }
            Section::Activity => {
                paragraph(ui, "Latest 80 audit events");
                ui.add_space(12.);
                activity(ui, d.activity.iter(), 80)
            }
            Section::Security => {
                card(ui, |ui| {
                    field(
                        ui,
                        "Vault",
                        if d.status.mode == Mode::System {
                            "System"
                        } else {
                            "Personal"
                        },
                        false,
                    );
                    divider(ui);
                    field(ui, "Security keys", &d.status.keys.to_string(), false);
                    divider(ui);
                    field(
                        ui,
                        "Verification",
                        if d.status.touch {
                            "Security key required"
                        } else {
                            "Password or enrolled key"
                        },
                        false,
                    );
                });
                let r = actions(ui);
                if Button::new("Lock desktop").icon(Icon::Lock).left(ui, r) {
                    self.emit(Message::LockDesktop)
                }
                if Button::new("Lock vault").right(ui, r) {
                    self.emit(Message::Lock)
                }
                self.connected(ui, inv, l, |_| true);
            }
            _ => {
                self.settings(ui, d);
            }
        }
    }
}

impl Dialog {
    pub(super) fn access(
        action: &mut Option<Message>,
        ui: &mut Ui,
        d: &Snapshot,
        it: &VisibleItem,
    ) {
        paragraph(ui, format!("{} / {}", label(it), short(&it.id)));
        section(ui, "Current read grants");
        let mut grants = grants_for(it, d).peekable();
        if grants.peek().is_none() {
            paragraph(ui, "No current read grants.")
        }
        for g in grants {
            card(ui, |ui| {
                row(
                    ui,
                    Mark::App(&g.subject),
                    &app_name(&g.subject),
                    &grant_name(g),
                    "",
                );
                divider(ui);
                field(ui, "Identity", &path(&g.subject), true);
                if let SubjectMatch::Digest { sha256, .. } = &g.subject {
                    divider(ui);
                    field(ui, "SHA-256", sha256, true)
                }
                divider(ui);
                field(ui, "Scope", grant_scope(g), false);
            });
            ui.add_space(8.);
            if g.ops == Ops::READ && g.object == ObjectMatch::Item(it.id) {
                let r = band(ui, TOOL_HEIGHT);
                if Button::new("Revoke read permission")
                    .kind(Kind::Danger)
                    .right(ui, r)
                {
                    *action = Some(Message::Revoke(g.id));
                }
            }
            ui.add_space(10.);
        }
        info(
            ui,
            "Policy and ownership are checked again on every read. No secret was requested.",
        );
        let r = actions(ui);
        if Button::primary("Done").right(ui, r) {
            *action = Some(Message::Cancel)
        }
    }
}

impl Check {
    pub(super) fn check(
        &mut self,
        action: &mut Option<Message>,
        ui: &mut Ui,
        d: &Snapshot,
        ready: bool,
    ) {
        use vaultd_proto::{Op, application::Source};
        let inv = &d.inventory;
        let mut app = self.app.clone();
        caption(ui, "Application");
        select(
            ui,
            "check-application",
            &mut app,
            d.applications.iter().map(|(app, group)| {
                let origin = app
                    .client
                    .as_ref()
                    .map(|id| safe(id))
                    .unwrap_or_else(|| path(&app.holder));
                (app.clone(), format!("{} / {origin}", safe(&group.name)))
            }),
        );
        let changed = app != self.app;
        if changed {
            *self = Self::new(d, app);
        }
        let previous = (self.item, self.op);
        let portal = self.app.client.is_some();
        if !portal {
            ui.add_space(14.);
            caption(ui, "Action");
            select(
                ui,
                "check-action",
                &mut self.op,
                [
                    (Op::Read, "Read".into()),
                    (Op::Write, "Write".into()),
                    (Op::Delete, "Delete".into()),
                ],
            );
        }
        ui.add_space(14.);
        let mut item = self.item;
        caption(ui, if portal { "Read portal key" } else { "Item" });
        select(
            ui,
            "check-item",
            &mut item,
            inv.items.iter().filter(|it| self.eligible(it)).map(|it| {
                let owner = if it.meta.owner.is_some() {
                    owner_label(it)
                } else {
                    collection(inv, it.collection)
                };
                (
                    Some(it.id),
                    format!("{} / {owner} / {}", label(it), short(&it.id)),
                )
            }),
        );
        self.item = item;
        let selection_changed = changed || previous != (self.item, self.op);
        if selection_changed {
            self.preview = None;
        }
        ui.add_space(18.);
        if self.app.source == Source::Reported {
            paragraph(
                ui,
                "This app ID was reported but not verified by the portal. Access cannot be determined.",
            );
        } else if let Some(it) = self.item.and_then(|id| inv.item(id)) {
            if let Some(result) = self.result(d.revision) {
                decision(ui, d, it, result);
            } else if ready || selection_changed {
                *action = Some(Message::Preview);
                paragraph(ui, "Checking access...");
            } else {
                paragraph(ui, "Waiting for a decision.");
            }
            ui.add_space(14.);
            paragraph(
                ui,
                if portal {
                    "Checks only this app's portal key. No secret is read."
                } else {
                    "Desktop service request. No secret is read."
                },
            );
        } else {
            paragraph(ui, "No visible item to check.");
        }
        let r = actions(ui);
        if Button::primary("Done").right(ui, r) {
            *action = Some(Message::Cancel)
        }
    }
}

fn decision(
    ui: &mut Ui,
    data: &Snapshot,
    item: &VisibleItem,
    result: &vaultd_proto::AccessPreview,
) {
    use vaultd_proto::{DecisionKind, Level};
    let (glyph, title) = match result.decision {
        DecisionKind::Allow => (Icon::Check, "Allowed"),
        DecisionKind::Deny => (Icon::Denied, "Denied"),
        DecisionKind::Ask => (
            Icon::Shield,
            match result.approval {
                Some(Level::Touch) => "Requires security key",
                Some(Level::Password) => "Requires password",
                None => "Requires approval",
            },
        ),
        DecisionKind::Unknown => (Icon::Info, "Cannot determine access"),
    };
    let detail = match (result.decision, result.reason.as_str()) {
        (DecisionKind::Ask, "Approval required") => {
            "The app must ask before it can proceed.".into()
        }
        (DecisionKind::Deny, "Private key belongs to another application") => {
            format!("This private key belongs to {}.", owner_label(item))
        }
        _ => safe(&result.reason),
    };
    card(ui, |ui| {
        row(ui, glyph.into(), title, &detail, "");
        divider(ui);
        field(ui, "Owner", &owner_label(item), false);
        if let Some(grant) = data.grants.iter().find(|g| Some(g.id) == result.grant) {
            divider(ui);
            field(ui, grant_scope(grant), &grant_name(grant), false);
        }
    });
}
