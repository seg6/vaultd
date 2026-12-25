//! What the prompt shows, apart from the window it is shown in.
//!
//! Keeping the content separate lets it be laid out once off screen to learn
//! its height before any window exists.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Key, Label, Margin, RichText, TextStyle, TextWrapMode, Ui, Vec2, WidgetText, vec2,
};
use vaultd_proto::Lifetime;
use vaultd_proto::prompt::{PromptAnswer, PromptKey, PromptRequest, PromptWhat};
use vaultd_proto::token::{KeyAttempts, TokenError};

use crate::field::PasswordField;
use crate::text;
use crate::theme::{self, BODY, Fonts, MARGIN, Palette, SMALL, Strong, TITLE, WIDTH};
use crate::widgets::{self, Face, Look, Mark, Row};

/// How round the corners of the window are, where they can be.
pub const RADIUS: f32 = 14.0;

pub enum State {
    Editing,
    /// An answer is with the core.
    Checking,
    /// No answer is taken until this instant.
    Throttled(Instant),
}

/// What a security key is doing, or did last.
pub enum KeyNote {
    /// Nothing to say beyond asking for the touch.
    Ready,
    Insert,
    Touch,
    /// The password opened the store; what is asked takes a key too.
    Needed,
    Failed(TokenError),
}

/// Something that just happened to a touch, which the fingerprint shows.
pub enum Flash {
    /// The finger or the key was the wrong one.
    Wrong,
    /// The touch was taken.
    Done,
}

/// What the user did in a frame.
pub enum Action {
    None,
    Cancel,
    Submit,
}

pub struct View {
    request: PromptRequest,
    field: PasswordField,
    lifetime: Lifetime,
    pub state: State,
    /// The last password was wrong.
    pub wrong: bool,
    pub focus_field: bool,
    deadline: Instant,
    strong: Strong,
    /// The requesting program as the user knows it.
    name: String,
    face: Face,
    /// Whether the corners of the window are round. The window never has
    /// a frame from anybody: the prompt draws its own edge and is moved by
    /// its background.
    round: bool,
    /// How wide the prompt is.
    width: f32,
    /// The answer is a touch of a security key, not the password.
    pub key: bool,
    pub attempts: KeyAttempts,
    // Once offered, a password stays available if the user retries the key.
    password_offered: bool,
    /// The key wants its PIN, and the field is for that.
    pub pin: bool,
    pub key_note: KeyNote,
    pub choices: vaultd_proto::token::KeyChoices,
    pub kind: Option<vaultd_proto::token::KeyKind>,
    /// What last happened to a touch, and when.
    pub flash: Option<(Flash, Instant)>,
}

impl View {
    pub fn new(
        request: PromptRequest,
        strong: Strong,
        name: String,
        face: Face,
        round: bool,
        width: f32,
    ) -> View {
        View {
            field: PasswordField::new(),
            lifetime: request.lifetime,
            state: State::Editing,
            wrong: false,
            focus_field: true,
            deadline: Instant::now() + Duration::from_secs(u64::from(request.timeout)),
            strong,
            name,
            face,
            round,
            width,
            key: request.key == PromptKey::Only,
            attempts: KeyAttempts::default(),
            password_offered: false,
            pin: false,
            key_note: KeyNote::Ready,
            choices: Default::default(),
            kind: None,
            flash: None,
            request,
        }
    }

    /// Whether a security key is being asked for a touch right now. The
    /// touch is then the answer, and there is no button to choose.
    pub fn waiting(&self) -> bool {
        self.key && matches!(self.state, State::Checking)
    }

    /// Whether the user may switch between the password and a key.
    pub fn can_switch(&self) -> bool {
        self.optional_key() && self.password_offered
    }

    pub fn optional_key(&self) -> bool {
        self.request.key == PromptKey::Offer
    }

    pub fn start(&mut self, present: impl FnOnce() -> bool) {
        if self.optional_key() {
            self.key = present();
            self.password_offered = !self.key;
        }
    }

    pub fn require_key(&mut self) {
        self.request.key = PromptKey::Only;
        self.choose(true);
    }

    pub fn choose(&mut self, key: bool) {
        self.key = key;
        self.password_offered |= !key;
        self.attempts = KeyAttempts::default();
        self.pin = false;
        self.key_note = KeyNote::Ready;
        self.flash = None;
        self.wrong = false;
        self.field.clear();
        self.focus_field = true;
        self.state = State::Editing;
    }

    /// The request in one breath, for a screen reader: what the heading,
    /// the line under it, the program's path, the items and the caution
    /// say on screen.
    fn spoken(&self) -> String {
        let request = &self.request;
        let mut parts = vec![text::heading(request), text::asks(request, &self.name)];
        if let PromptWhat::Access(access) = &request.what
            && text::single_label(access).is_none()
            && !access.locked
        {
            parts.extend(access.labels.iter().cloned());
            parts.extend(text::unnamed_items(access));
        }
        for row in text::details(request, &self.name) {
            let value = match &row {
                text::Detail::Program { exe, script } => {
                    let mut path = home_as_tilde(exe);
                    if let Some(script) = script {
                        path.push(' ');
                        path.push_str(&home_as_tilde(script));
                    }
                    path
                }
                text::Detail::RelayedBy(path) => home_as_tilde(path),
                row => text::detail_value(row),
            };
            parts.push(format!("{}: {value}", text::detail_label(&row)));
        }
        parts.extend(text::locked_note(request));
        parts.extend(text::caution(request, &self.name));
        parts.join(". ")
    }

    /// Whether what is behind the window's corners shows through.
    pub fn round(&self) -> bool {
        self.round
    }

    /// The answer the user has entered. Wipes the field.
    pub fn answer(&mut self) -> PromptAnswer {
        if self.key {
            // A PIN taken for an earlier wait is gone; without one the key
            // says it wants it, which is better than an empty PIN that
            // would count as a wrong one.
            let pin = (self.pin && !self.field.is_empty()).then(|| self.field.take());
            return PromptAnswer::Key {
                device: self.choices.selected.clone(),
                lifetime: self.lifetime,
                pin,
            };
        }
        PromptAnswer::Password {
            password: self.field.take(),
            lifetime: self.lifetime,
        }
    }

    pub fn wipe(&mut self) {
        self.field.clear();
    }

    /// Draws the prompt at the top of `ui` and returns its height.
    pub fn show(&mut self, ui: &mut Ui) -> (Action, f32) {
        let look = Look {
            palette: Palette::of(ui),
            strong: self.strong,
        };
        let whole = ui.max_rect();
        let radius = if self.round { RADIUS } else { 0.0 };
        ui.painter().rect_filled(whole, radius, look.palette.bg);
        ui.painter().rect_stroke(
            whole,
            radius,
            egui::Stroke::new(1.0, look.palette.border),
            egui::StrokeKind::Inside,
        );
        // With no title bar to take hold of, the background moves the
        // window: a press that no button, field or text takes. It is not a
        // widget of its own, which a screen reader would find as a
        // nameless thing to stop at.
        let pressed = ui.input(|input| input.pointer.primary_pressed());
        if pressed && !ui.ctx().egui_is_using_pointer() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        // What a screen reader announces when the window opens.
        let title = text::window_title(&self.request);
        ui.ctx()
            .accesskit_node_builder(egui::accesskit_root_id(), |node| {
                node.set_role(egui::accesskit::Role::Dialog);
                node.set_label(title);
            });
        let mut action = Action::None;
        let laid_out = egui::Frame::new()
            .inner_margin(Margin {
                left: MARGIN as i8,
                right: MARGIN as i8,
                top: MARGIN as i8 + 4,
                bottom: MARGIN as i8 - 2,
            })
            .show(ui, |ui| {
                ui.set_width(self.width - 2.0 * MARGIN);
                action = self.body(ui, &look);
            });
        if ui.input(|input| input.key_pressed(Key::Escape)) {
            action = Action::Cancel;
        }
        (action, laid_out.response.rect.height())
    }

    fn header(&self, ui: &mut Ui, look: &Look) {
        let palette = look.palette;
        let request = &self.request;
        ui.vertical_centered(|ui| {
            widgets::face(ui, look, &self.face, &self.name);
            ui.add_space(16.0);
            let heading = text::heading(request);
            let strong = |line: String| look.strong.text(line, TITLE).color(palette.text);
            for line in balanced(ui, &heading, strong) {
                ui.add(Label::new(strong(line)).wrap());
            }
            ui.add_space(5.0);
            let asks = text::asks(request, &self.name);
            let muted = |line: String| RichText::new(line).size(BODY).color(palette.muted);
            for line in balanced(ui, &asks, muted) {
                ui.add(Label::new(muted(line)).wrap());
            }
        });
    }

    /// The box of labelled rows that says which program asks, and what
    /// else is unusual about the request.
    fn details(&self, ui: &mut Ui, look: &Look) {
        let palette = look.palette;
        let rows = text::details(&self.request, &self.name);
        egui::Frame::new()
            .fill(palette.card)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(theme::RADIUS)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 8.0;
                let labels: Vec<String> = rows.iter().map(text::detail_label).collect();
                let column = labels
                    .iter()
                    .map(|label| width_of(ui, RichText::new(label).size(SMALL)))
                    .fold(0.0, f32::max)
                    + 14.0;
                for (row, label) in rows.iter().zip(labels) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing = vec2(0.0, 2.0);
                        ui.allocate_ui_with_layout(
                            vec2(column, 0.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_width(column);
                                ui.add(Label::new(
                                    RichText::new(label).size(SMALL).color(palette.faint),
                                ));
                            },
                        );
                        ui.vertical(|ui| match row {
                            text::Detail::Program { exe, script } => {
                                let exe = home_as_tilde(exe);
                                let script = script.as_deref().map(home_as_tilde);
                                for line in path_lines(ui, &exe, script.as_deref()) {
                                    ui.add(
                                        Label::new(
                                            RichText::new(line)
                                                .font(path_font())
                                                .color(palette.text),
                                        )
                                        .wrap(),
                                    );
                                }
                            }
                            text::Detail::RelayedBy(path) => {
                                for line in path_lines(ui, &home_as_tilde(path), None) {
                                    ui.add(
                                        Label::new(
                                            RichText::new(line)
                                                .font(path_font())
                                                .color(palette.text),
                                        )
                                        .wrap(),
                                    );
                                }
                            }
                            row => {
                                let color = match row {
                                    text::Detail::CreatedBy(_) => palette.caution,
                                    _ => palette.text,
                                };
                                let value = text::detail_value(row);
                                let styled =
                                    |line: String| RichText::new(line).size(SMALL).color(color);
                                let lines = balanced(ui, &value, styled).join("\n");
                                ui.add(Label::new(styled(lines)).wrap());
                            }
                        });
                    });
                }
            });
    }

    fn body(&mut self, ui: &mut Ui, look: &Look) -> Action {
        let palette = look.palette;
        self.header(ui, look);

        if let PromptWhat::Access(access) = &self.request.what
            && text::single_label(access).is_none()
            && !access.locked
        {
            ui.add_space(18.0);
            let rest = text::unnamed_items(access);
            let mut rows: Vec<Row<'_>> = access
                .labels
                .iter()
                .map(|label| Row {
                    label,
                    quiet: false,
                })
                .collect();
            if let Some(rest) = &rest {
                rows.push(Row {
                    label: rest,
                    quiet: true,
                });
            }
            widgets::rows(ui, look, &rows);
        }

        ui.add_space(16.0);
        self.details(ui, look);

        if let Some(note) = text::locked_note(&self.request) {
            ui.add_space(14.0);
            ui.vertical_centered(|ui| {
                let styled = |line: String| RichText::new(line).size(BODY).color(palette.text);
                let lines = balanced(ui, &note, styled).join("\n");
                ui.add(Label::new(styled(lines)).wrap());
            });
        }

        if let Some(caution) = text::caution(&self.request, &self.name) {
            ui.add_space(16.0);
            widgets::caution(ui, look, &caution);
        }

        let editing = matches!(self.state, State::Editing);
        let waiting = self.waiting();
        // The key is asked with the lifetime as it was: a new choice asks
        // it again with that one.
        let mut ask_again = false;
        if self.request.lifetimes.len() > 1 {
            ui.add_space(if text::caution(&self.request, &self.name).is_some() {
                10.0
            } else {
                18.0
            });
            let changed = widgets::lifetimes(
                ui,
                look,
                &mut self.lifetime,
                &self.request.lifetimes,
                editing || waiting,
            );
            ask_again = waiting && changed;
        }

        ui.add_space(if self.request.lifetimes.len() > 1 {
            10.0
        } else {
            16.0
        });
        // While a key is the answer, a row that asks for the touch stands
        // where the password goes. The field is back for the key's PIN.
        let shows_field = !self.key || (self.pin && editing);
        // The window opens with the field focused, and the field is all a
        // screen reader then reads out. Who is asking for what goes with it.
        let asked = self.spoken();
        let field = if shows_field {
            let label = if self.key {
                text::pin()
            } else {
                text::password()
            };
            let field = self.field.show(ui, look.palette, editing, &label);
            ui.ctx().accesskit_node_builder(field.id, |node| {
                node.set_description(asked);
            });
            // The password field is where typing goes unless the user moved
            // to another control: at the start, after a wrong password, and
            // when focus was dropped by a click on nothing or by the window
            // losing it.
            let nothing_focused = ui.memory(|memory| memory.focused().is_none());
            if editing && (self.focus_field || nothing_focused) {
                field.request_focus();
                self.focus_field = false;
            }
            Some(field)
        } else {
            let since = |at: &Instant| at.elapsed().as_secs_f32();
            let mark = match &self.flash {
                Some((Flash::Done, at)) => Mark::Done(since(at)),
                Some((Flash::Wrong, at)) if since(at) < 0.9 => Mark::Wrong(since(at)),
                _ if waiting && !matches!(self.key_note, KeyNote::Insert) => Mark::Waiting,
                _ => Mark::Still,
            };
            let spoken = format!("{}. {asked}", text::key_touch(&self.request));
            widgets::touch(ui, look.palette, self.kind, mark, &spoken);
            None
        };

        let deadline = self.deadline;
        let closing = |ui: &Ui| {
            let left = deadline.saturating_duration_since(Instant::now());
            ui.ctx().request_repaint_after(Duration::from_secs(1));
            (left <= Duration::from_secs(30))
                .then(|| (text::closes_in(left.as_secs()), palette.muted))
        };
        let status = match self.state {
            // Asking again after these, so the touch row says what to do.
            State::Checking if self.key => match &self.key_note {
                KeyNote::Insert => Some((text::key_insert(), palette.text)),
                KeyNote::Failed(TokenError::NoMatch) => Some((text::key_no_match(), palette.error)),
                KeyNote::Failed(TokenError::NotEnrolled) => {
                    Some((text::key_not_enrolled(), palette.error))
                }
                KeyNote::Needed => Some((text::key_needed(), palette.text)),
                _ => closing(ui)
                    .filter(|_| {
                        deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(8)
                    })
                    .or_else(|| self.kind.map(|kind| (text::key_hint(kind), palette.text))),
            },
            State::Checking => Some((text::checking(), palette.muted)),
            State::Throttled(until) => {
                let left = until.saturating_duration_since(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_millis(250));
                Some((text::throttled(left.as_secs() + 1), palette.error))
            }
            State::Editing if self.key => match &self.key_note {
                KeyNote::Failed(TokenError::PinRequired) => Some((text::key_pin(), palette.text)),
                KeyNote::Failed(why) => Some((why.to_string(), palette.error)),
                KeyNote::Needed => Some((text::key_needed(), palette.text)),
                _ => closing(ui),
            },
            State::Editing if self.wrong => Some((text::wrong_password(), palette.error)),
            State::Editing if matches!(self.key_note, KeyNote::Failed(_)) => {
                Some((text::key_fallback(), palette.text))
            }
            State::Editing => closing(ui),
        };
        // The line is always there, so the window keeps its height as
        // messages come and go.
        ui.add_space(7.0);
        let (line, color) = status.unwrap_or((" ".to_owned(), palette.bg));
        let line = RichText::new(line).size(SMALL).color(color);
        if shows_field {
            ui.label(line);
        } else {
            // Under the fingerprint, which is centred.
            ui.vertical_centered(|ui| ui.label(line));
        }
        if shows_field {
            ui.add_space(12.);
        } else {
            ui.add_space(11.);
            if vault_prompt::touch::picker(ui, &mut self.choices) {
                self.choose(true);
                self.kind = self.choices.selected().map(|d| d.kind);
                return Action::Submit;
            }
            ui.add_space(if self.can_switch() { 8. } else { 20. });
        }

        let (no, yes) = match self.request.what {
            PromptWhat::Unlock => (text::cancel(), text::unlock()),
            PromptWhat::Access(_) => (text::deny(), text::allow()),
        };
        let ready = editing && (!shows_field || !self.field.is_empty());
        let mut submit = ready
            && field.is_some_and(|field| field.has_focus())
            && ui.input(|input| input.key_pressed(Key::Enter));
        let mut cancel = false;
        if self.can_switch() {
            let other = if self.key {
                text::use_password()
            } else {
                text::use_key()
            };
            let switch = ui
                .vertical_centered(|ui| {
                    ui.add_enabled(
                        editing || waiting,
                        egui::Button::new(RichText::new(other).size(SMALL)).frame(false),
                    )
                })
                .inner;
            if switch.clicked() {
                self.choose(!self.key);
                submit = self.key;
            }
            ui.add_space(8.0);
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            if waiting {
                // The touch is the other answer.
                let width = ui.available_width();
                cancel |= widgets::button(ui, look, &no, false, true, width).clicked();
            } else {
                let width = (ui.available_width() - 10.0) / 2.0;
                cancel |= widgets::button(ui, look, &no, false, true, width).clicked();
                submit |= widgets::button(ui, look, &yes, true, ready, width).clicked();
            }
        });

        if cancel {
            Action::Cancel
        } else if submit || ask_again {
            Action::Submit
        } else {
            Action::None
        }
    }
}

/// Lays the prompt out without a window and returns the size it needs.
///
/// The window is created at exactly this size and never resized: a Wayland
/// client that changes its own size right after appearing races with the
/// compositor placing it, and a fixed size is also what makes tiling
/// compositors float the window.
///
/// The width is always [`WIDTH`].
pub fn measure(request: &PromptRequest, fonts: &Fonts, name: &str) -> Vec2 {
    let ctx = egui::Context::default();
    fonts.install(&ctx);
    let input = |width: f32| egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            vec2(width, 4096.0),
        )),
        ..Default::default()
    };
    let width = WIDTH;
    let mut height = 0.0;
    // The first pass loads the fonts the widths are measured in; wrapped,
    // centred text settles on the second.
    for _ in 0..2 {
        // Where the user may switch between the password and a key, the
        // window has room for whichever needs more.
        let modes: &[bool] = match request.key {
            PromptKey::Offer => &[false, true],
            key => &[key == PromptKey::Only],
        };
        height = 0.0;
        let mut output = ctx.run_ui(input(width), |ui| {
            for &key in modes {
                let mut view = View::new(
                    request.clone(),
                    fonts.strong,
                    name.to_owned(),
                    Face::Letter('a'),
                    false,
                    width,
                );
                view.key = key;
                view.password_offered = true;
                ui.scope(|ui| height = f32::max(height, view.show(ui).1));
            }
        });
        // Nothing is drawn from this context, so its textures go unused.
        output.textures_delta.clear();
    }
    vec2(width, height.ceil() + 1.0)
}

/// How wide a text is when it is all on one line.
pub fn width_of(ui: &Ui, text: RichText) -> f32 {
    WidgetText::from(text)
        .into_galley(
            ui,
            Some(TextWrapMode::Extend),
            f32::INFINITY,
            TextStyle::Body,
        )
        .size()
        .x
}

/// The lines of a text in the room `ui` has, as few as fit and as even as
/// can be, so that none ends in one word alone.
pub fn balanced(ui: &Ui, text: &str, styled: impl Fn(String) -> RichText) -> Vec<String> {
    crate::wrap::balance(text, ui.available_width(), |line| {
        width_of(ui, styled(line.to_owned()))
    })
}

/// A path under the user's home directory, written from `~`.
pub fn home_as_tilde(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let home = home.trim_end_matches('/');
    match path.strip_prefix(home) {
        Some(rest) if !home.is_empty() && rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_owned(),
    }
}

/// The program's path with the script after it on one line where both fit
/// whole, else each on a line of its own, shortened to fit.
pub fn path_lines(ui: &Ui, exe: &str, script: Option<&str>) -> Vec<String> {
    let Some(script) = script else {
        return vec![shorten_path(ui, exe)];
    };
    let both = format!("{exe} {script}");
    if fits_monospace(ui, &both) {
        return vec![both];
    }
    vec![shorten_path(ui, exe), shorten_path(ui, script)]
}

/// Paths are set in monospace, the size of the text beside them.
pub fn path_font() -> egui::FontId {
    egui::FontId::monospace(SMALL)
}

fn fits_monospace(ui: &Ui, text: &str) -> bool {
    let galley =
        ui.painter()
            .layout_no_wrap(text.to_owned(), path_font(), egui::Color32::PLACEHOLDER);
    galley.size().x <= ui.available_width()
}

/// Fits a path on one line by leaving out directories in the middle. Where a
/// program lives and what it is called both say more than the way between.
fn shorten_path(ui: &Ui, path: &str) -> String {
    let fits = |text: &str| fits_monospace(ui, text);
    if fits(path) {
        return path.to_owned();
    }
    // What the path starts from: the root, `~` or a directory of its own.
    let (root, rest) = match path.strip_prefix('/') {
        Some(rest) => ("", rest),
        None => path.split_once('/').unwrap_or(("", path)),
    };
    let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    for head in (0..=2usize).rev() {
        for tail in (1..parts.len().saturating_sub(head)).rev() {
            let mut short = root.to_owned();
            for part in &parts[..head] {
                short.push('/');
                short.push_str(part);
            }
            short.push_str("/\u{2026}/");
            short.push_str(&parts[parts.len() - tail..].join("/"));
            if fits(&short) {
                return short;
            }
        }
    }
    path.to_owned()
}
