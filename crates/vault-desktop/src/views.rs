//! The vault stays mounted while a form or connection dialog is open.

use super::*;
use crate::design::*;
use crate::model::*;
use eframe::egui::{Align, Color32, Frame, Rect, ScrollArea, Stroke, StrokeKind, UiBuilder, vec2};
use vaultd_proto::{
    AuditEntry, ConnectionInfo, GrantInfo, Lookup, LookupStatus, ObjectMatch, Ops, SubjectMatch,
    shown::{self, short},
};

mod auth;
mod detail;
mod dialogs;
mod lookup;
mod settings;

fn kind(it: &VisibleItem) -> (Icon, &'static str) {
    let m = &it.meta;
    if m.content_type == vaultd_proto::SSH_KEY_TYPE {
        return (Icon::Terminal, "SSH key");
    }
    if vaultd_proto::is_private_key(&m.attrs) {
        return (
            Icon::Key,
            if vaultd_proto::is_browser_key(&m.attrs) {
                "Browser key"
            } else {
                "Portal key"
            },
        );
    }
    match m.attrs.get("vaultd:kind").map(String::as_str) {
        Some("token") => (Icon::Token, "API token"),
        Some("note") => (Icon::Note, "Secure note"),
        Some("password") if m.label.to_ascii_lowercase().contains("mail") => {
            (Icon::Mail, "Password")
        }
        Some("password") => (Icon::Key, "Password"),
        _ => (Icon::Key, "Credential"),
    }
}

fn clock(ts: i64) -> String {
    if ts == 0 {
        return "Never".into();
    }
    let t = ts as libc::time_t;
    // SAFETY: localtime_r writes to the supplied tm, read only on success.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return ts.to_string();
        }
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

fn pane(ui: &mut Ui, r: Rect, fill: Color32) -> Ui {
    ui.painter().rect_filled(r, 0, fill);
    ui.painter()
        .vline(r.right(), r.y_range(), Stroke::new(1., colors(ui).rule));
    let mut child = ui.new_child(UiBuilder::new().max_rect(r));
    child.set_clip_rect(r);
    child
}

fn count(ui: &Ui, r: Rect, n: usize, active: bool) {
    let p = colors(ui);
    let b = Rect::from_center_size(r.center(), vec2(if n >= 100 { 34. } else { 22. }, 20.));
    ui.painter()
        .rect_filled(b, 6, if active { p.tint } else { p.raise });
    put(
        ui,
        b,
        Align::Center,
        text(
            ui,
            n.to_string(),
            12.,
            550,
            if active { p.accent } else { p.sub },
        ),
    );
}

fn entry(ui: &mut Ui, m: Mark<'_>, name: &str, sub: &str, selected: bool, shared: bool) -> bool {
    let p = colors(ui);
    let r = band(ui, ENTRY_HEIGHT);
    let response = hit(ui, r, name);
    if selected {
        ui.painter().rect(
            r,
            9,
            p.focus,
            Stroke::new(1., p.accent.gamma_multiply(0.18)),
            StrokeKind::Inside,
        );
    } else if response.hovered() {
        ui.painter().rect_filled(r, 9, p.hover);
    }
    let inner = r.shrink2(vec2(if r.width() < 240. { 10. } else { 12. }, 0.));
    mark(ui, start(inner, 36.).center(), m, 36.);
    pair(
        ui,
        slice(
            inner,
            if r.width() < 240. { 45. } else { 48. },
            if shared { 20. } else { 0. },
        ),
        name,
        sub,
    );
    if shared {
        icon(ui, end(inner, 15.).center(), Icon::Share, 15., p.muted)
    }
    ui.add_space(3.);
    response.on_hover_text(format!("{name}\n{sub}")).clicked()
}

pub(super) fn user_input(event: &egui::Event) -> bool {
    use egui::Event;
    matches!(
        event,
        Event::Key {
            pressed: true,
            repeat: false,
            ..
        } | Event::Text(_)
            | Event::Paste(_)
            | Event::Cut
            | Event::Copy
            | Event::PointerButton { pressed: true, .. }
            | Event::MouseWheel { .. }
            | Event::Touch {
                phase: egui::TouchPhase::Start,
                ..
            }
    )
}

impl Desktop {
    pub(super) fn render(&mut self, ui: &mut Ui) {
        let busy = self.blocked();
        let ctx = ui.ctx().clone();
        let mut action = None;
        match &mut self.session {
            Session::Ready(ws) => {
                if ctx.input(|i| i.focused && i.events.iter().any(user_input)) {
                    ws.input_at = Some(Instant::now());
                }
                let mut view = Browser {
                    nav: &mut ws.nav,
                    action: None,
                    modal: ws.dialog.is_some() || ws.approval.is_some(),
                };
                view.render(ui, &ws.data, busy, &self.error);
                action = view.action;
                if let Some(request) = &mut ws.approval {
                    action =
                        request
                            .gate
                            .authenticate(&ctx, busy, &self.error, Some(request.purpose));
                } else if let Some(dialog) = &mut ws.dialog {
                    action = dialog.overlay(&ctx, &ws.data, busy, &self.error);
                }
            }
            Session::Gate(gate) => {
                egui::CentralPanel::default()
                    .frame(Frame::new().fill(colors(ui).rail))
                    .show(ui, |_| {});
                action = gate.authenticate(&ctx, busy, &self.error, None);
            }
            session => {
                egui::CentralPanel::default()
                    .frame(Frame::new().fill(colors(ui).rail))
                    .show(ui, |_| {});
                dialog(
                    &ctx,
                    egui::Id::unique("authentication"),
                    412.,
                    "",
                    busy,
                    |ui| {
                        if !self.error.is_empty() {
                            message(ui, &safe(&self.error));
                            ui.add_space(14.);
                        }
                        match session {
                            Session::Uninitialised => {
                                ui.label(bold(ui, "Set up vaultd", HERO));
                                paragraph(ui, "Create a vault with vaultctl init, then refresh.");
                                let r = actions(ui);
                                if Button::primary("Refresh").at(ui, r) {
                                    action = Some(Message::Refresh);
                                }
                            }
                            Session::Offline if !busy => {
                                let r = actions(ui);
                                if Button::primary("Reconnect").at(ui, r) {
                                    action = Some(Message::Refresh)
                                }
                            }
                            _ => {
                                ui.spinner();
                            }
                        }
                    },
                );
            }
        }
        if let Some(msg) = action
            && !busy
        {
            self.dispatch(msg);
            ctx.request_repaint();
        }
    }
}

struct Browser<'a> {
    nav: &'a mut Navigation,
    action: Option<Message>,
    modal: bool,
}

impl Browser<'_> {
    fn emit(&mut self, msg: Message) {
        self.action = Some(msg)
    }

    fn render(&mut self, ui: &mut Ui, d: &Snapshot, busy: bool, error: &str) {
        let p = colors(ui);
        let inv = &d.inventory;
        let l = &d.lookups;
        let modal = self.modal;
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg))
            .show(ui, |ui| {
                if busy {
                    ui.disable()
                }
                let all = ui.available_rect_before_wrap();
                let w = all.width();
                let rail = if w < 970. {
                    65.
                } else if w <= 1090. {
                    170.
                } else {
                    (w * 0.169).clamp(195., 247.).round()
                };
                let list = if w <= 1090. {
                    236.
                } else {
                    (w * 0.245).clamp(265., 360.).round()
                };
                self.nav(&mut pane(ui, start(all, rail - 1.), p.rail), inv, d);
                let mut right = slice(all, rail, 0.);
                let split = matches!(
                    self.nav.section,
                    Section::Secrets | Section::Apps | Section::All | Section::Collection(_)
                );
                if split {
                    self.browser(&mut pane(ui, start(right, list - 1.), p.list), inv, d, l);
                    right = slice(right, list, 0.);
                }
                let pad = if w <= 1090. {
                    20.
                } else {
                    (w * 0.03).clamp(23., 56.)
                };
                let margin = pad.max((right.width() - 960.) / 2.);
                let mut content = ui.new_child(UiBuilder::new().max_rect(right));
                content.set_clip_rect(right);
                ScrollArea::vertical()
                    .id_salt(("details", self.nav.section, self.nav.selected, self.nav.tab))
                    .auto_shrink([false, false])
                    .show(&mut content, |ui| {
                        let column = slice(ui.max_rect(), margin, margin);
                        ui.scope_builder(UiBuilder::new().max_rect(column), |ui| {
                            if !error.is_empty() && !modal {
                                message(ui, &safe(error))
                            }
                            if split {
                                self.details(ui, inv, d, l)
                            } else {
                                self.utility(ui, inv, d, l)
                            }
                            ui.add_space(30.);
                        });
                    });
            });
    }

    fn nav_item(
        &mut self,
        ui: &mut Ui,
        section: Section,
        pic: Icon,
        label: &str,
        badge: Option<usize>,
    ) {
        let p = colors(ui);
        let r = band(ui, NAV_HEIGHT);
        let small = r.width() < 100.;
        let on = self.nav.section == section;
        let resp = hit(ui, r, label);
        if on || resp.hovered() {
            ui.painter()
                .rect_filled(r, RADIUS, if on { p.tint } else { p.hover });
        }
        icon(
            ui,
            if small {
                r.center()
            } else {
                r.left_center() + vec2(21., 0.)
            },
            pic,
            18.,
            if on { p.accent } else { p.sub },
        );
        if !small {
            put(
                ui,
                slice(r, 41., if badge.is_some() { 36. } else { 8. }),
                Align::LEFT,
                text(ui, label, BODY, 530, if on { p.accent } else { p.fg }),
            );
            if let Some(n) = badge {
                if section == Section::Requests {
                    count(ui, end(r, 35.), n, true)
                } else {
                    put(
                        ui,
                        slice(end(r, 44.), 0., 12.),
                        Align::RIGHT,
                        text(ui, n.to_string(), CAPTION, 400, p.muted),
                    )
                }
            }
        }
        if resp.on_hover_text(label).clicked() {
            self.emit(Message::Navigate(section))
        }
        ui.add_space(NAV_GAP);
    }

    fn nav(&mut self, ui: &mut Ui, inv: &Inventory, d: &Snapshot) {
        let p = colors(ui);
        let small = ui.available_width() < 100.;
        let pad = f32::from(SCROLL_GUTTER);
        let brand = band(ui, HEADER_HEIGHT).shrink2(vec2(pad, 0.));
        mark(
            ui,
            if small {
                brand.center()
            } else {
                start(brand, 51.).center()
            },
            Mark::Logo,
            31.,
        );
        if !small {
            put(
                ui,
                slice(brand, 51., 0.),
                Align::LEFT,
                text(ui, "vaultd", 21., 725, p.fg),
            )
        }
        ui.add_space(2.);
        let middle = (ui.available_height() - 170.).max(60.);
        ScrollArea::vertical()
            .id_salt("navigation")
            .content_margin(egui::Margin::symmetric(SCROLL_GUTTER, 0))
            .max_height(middle)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (s, i, t) in [
                    (Section::Apps, Icon::Apps, "Applications"),
                    (Section::Secrets, Icon::Personal, "My secrets"),
                    (Section::All, Icon::Items, "All items"),
                    (Section::Requests, Icon::Requests, "Requests"),
                    (Section::Activity, Icon::History, "Activity"),
                ] {
                    self.nav_item(
                        ui,
                        s,
                        i,
                        t,
                        (s == Section::Requests && !d.requests.is_empty())
                            .then_some(d.requests.len()),
                    )
                }
                if small {
                    ui.add_space(22.);
                } else {
                    // Keep the five destinations and first collection visible
                    // even at the minimum window height.
                    let space = (middle - 6. * (NAV_HEIGHT + NAV_GAP)).clamp(26., 54.);
                    let r = band(ui, space);
                    put(
                        ui,
                        slice(r, 11., 0.),
                        Align::LEFT,
                        text(ui, "Collections", 12., 620, p.muted),
                    );
                }
                for c in &inv.collections {
                    self.nav_item(
                        ui,
                        Section::Collection(c.id),
                        Icon::Folder,
                        &collection(inv, c.id),
                        Some(c.items as usize),
                    );
                }
            });
        let footer = ui.available_rect_before_wrap().shrink2(vec2(pad, 0.));
        let mut footer_ui = ui.new_child(UiBuilder::new().max_rect(footer));
        let ui = &mut footer_ui;
        self.nav_item(ui, Section::Security, Icon::Shield, "Security", None);
        self.nav_item(ui, Section::Settings, Icon::Settings, "Settings", None);
        ui.add_space(12.);
        divider(ui);
        ui.add_space(16.);
        let r = band(ui, TOOL_HEIGHT).shrink2(vec2(if small { 0. } else { 7. }, 0.));
        if !small {
            put(
                ui,
                r.translate(vec2(0., -9.)),
                Align::LEFT,
                bold(
                    ui,
                    if d.status.mode == Mode::System {
                        "System vault"
                    } else {
                        "Personal vault"
                    },
                    SMALL,
                ),
            );
            put(
                ui,
                r.translate(vec2(0., 10.)),
                Align::LEFT,
                text(ui, "Unlocked", CAPTION, 400, p.green),
            );
        }
        if Button::symbol(Icon::Lock, "Lock vault").right(ui, r) {
            self.emit(Message::Lock)
        }
    }

    fn browser(&mut self, ui: &mut Ui, inv: &Inventory, d: &Snapshot, l: &LookupStatus) {
        let personal_only = self.nav.section == Section::Secrets;
        let is_apps = self.nav.section == Section::Apps;
        let title = match self.nav.section {
            Section::Apps => "Applications".into(),
            Section::Secrets => "My secrets".into(),
            Section::Collection(id) => collection(inv, id),
            _ => "All items".into(),
        };
        let r = band(ui, HEADER_HEIGHT).shrink2(vec2(21., 0.));
        put(ui, slice(r, 0., 32.), Align::LEFT, bold(ui, title, TITLE));
        let bar = band(ui, TOOL_HEIGHT).shrink2(vec2(15., 0.));
        input(
            ui,
            slice(bar, 0., 43.),
            &mut self.nav.query,
            if is_apps {
                "Search apps"
            } else if personal_only {
                "Search secrets"
            } else {
                "Search items"
            },
            true,
        );
        if Button::symbol(
            Icon::Filter,
            if self.nav.filter {
                "Clear filter"
            } else {
                "Connected only"
            },
        )
        .kind(if self.nav.filter {
            Kind::Primary
        } else {
            Kind::Normal
        })
        .right(ui, bar)
        {
            self.nav.filter = !self.nav.filter;
        }
        ui.add_space(15.);
        let h = (ui.available_height() - if personal_only { 66. } else { 12. }).max(60.);
        let q = self.nav.query.to_lowercase();
        let mut programs = Vec::new();
        let mut items = Vec::new();
        if is_apps {
            programs = apps(d)
                .into_iter()
                .filter(|a| {
                    (!self.nav.filter || !d.applications[a].connections.is_empty())
                        && (q.is_empty()
                            || format!(
                                "{} {} {}",
                                d.applications[a].name,
                                path(&a.holder),
                                a.client.as_deref().unwrap_or_default()
                            )
                            .to_lowercase()
                            .contains(&q))
                })
                .collect();
            if !programs.iter().any(|a| Some(a) == self.nav.app.as_ref()) {
                self.nav.app = programs.first().cloned();
                self.nav.tab = 0;
            }
        } else {
            items = inv
                .items
                .iter()
                .filter(|it| {
                    (!personal_only || personal(it))
                        && !matches!(self.nav.section, Section::Collection(id) if it.collection != id)
                        && (!self.nav.filter || l.connections.iter().any(|r| r.item == it.id))
                        && (q.is_empty() || label(it).to_lowercase().contains(&q))
                })
                .collect();
            if !self.modal && !items.iter().any(|it| self.nav.selected == Some(it.id)) {
                self.nav.selected = items.first().map(|it| it.id);
                self.nav.tab = 0;
            }
        }
        let n = programs.len() + items.len();
        // Keep list layout and icon loading proportional to the viewport.
        ScrollArea::vertical()
            .id_salt(("entries", self.nav.section, self.nav.filter, &q))
            .max_height(h)
            .auto_shrink([false, false])
            .show_rows(ui, ENTRY_HEIGHT + 3., n, |ui, range| {
                let rect = slice(ui.max_rect(), 10., f32::from(SCROLL_GUTTER));
                let mut rows = ui.new_child(UiBuilder::new().max_rect(rect));
                for index in range {
                    if is_apps {
                        let a = &programs[index];
                        let sub = d
                            .activity
                            .iter()
                            .find(|e| e.record.outcome == "released" && a.related(e))
                            .map(|e| format!("Last read at {}", clock(e.ts)))
                            .unwrap_or_else(|| path(&a.holder));
                        let sub = if let Some(id) = &a.client {
                            format!("{} / {}", a.source.label(), safe(id))
                        } else {
                            sub
                        };
                        if entry(
                            &mut rows,
                            Mark::Application(a),
                            &safe(&d.applications[a].name),
                            &sub,
                            self.nav.app.as_ref() == Some(a),
                            false,
                        ) {
                            self.nav.app = Some(a.clone());
                            self.nav.tab = 0;
                        }
                    } else {
                        let it = items[index];
                        let (pic, ty) = kind(it);
                        let sub = format!("{ty} / {}", collection(inv, it.collection));
                        if entry(
                            &mut rows,
                            pic.into(),
                            &label(it),
                            &sub,
                            self.nav.selected == Some(it.id),
                            l.connections.iter().any(|r| r.item == it.id),
                        ) {
                            self.nav.selected = Some(it.id);
                            self.nav.tab = 0;
                        }
                    }
                }
            });
        count(ui, end(r, 22.), n, false);
        if personal_only {
            ui.add_space(13.);
            let r = band(ui, 37.).shrink2(vec2(15., 0.));
            if Button::new("New secret").icon(Icon::Plus).at(ui, r) {
                self.emit(Message::New)
            }
        }
    }
}
