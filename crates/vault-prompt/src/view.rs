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
use vaultd_proto::token::TokenError;

use crate::field::PasswordField;
use crate::text;
use crate::theme::{self, BODY, Fonts, MARGIN, Palette, SMALL, Strong, TITLE, WIDTH};
use crate::widgets::{self, Face, Look, Row};

/// How round the corners of the window are, where they can be.
const RADIUS: f32 = 14.0;

pub enum State {
    Editing,
    /// An answer is with the core.
    Checking,
    /// No answer is taken until this instant.
    Throttled(Instant),
}

/// What a security key is doing, or did last.
pub enum KeyNote {
    /// Nothing yet: the user is to choose the button and then touch.
    Ready,
    Insert,
    Touch,
    /// The password opened the store; what is asked takes a key too.
    Needed,
    Failed(TokenError),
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
    /// How wide the prompt is: [`WIDTH`], or wider where the choice of
    /// lifetimes needs it.
    width: f32,
    /// The answer is a touch of a security key, not the password.
    pub key: bool,
    /// The key wants its PIN, and the field is for that.
    pub pin: bool,
    pub key_note: KeyNote,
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
            pin: false,
            key_note: KeyNote::Ready,
            request,
        }
    }

    /// Whether the user may switch between the password and a key.
    fn can_switch(&self) -> bool {
        self.request.key == PromptKey::Offer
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
            let pin = self.pin.then(|| self.field.take());
            return PromptAnswer::Key {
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
        if self.request.lifetimes.len() > 1 {
            ui.add_space(if text::caution(&self.request, &self.name).is_some() {
                10.0
            } else {
                18.0
            });
            widgets::lifetimes(
                ui,
                look,
                &mut self.lifetime,
                &self.request.lifetimes,
                editing,
            );
        }

        ui.add_space(if self.request.lifetimes.len() > 1 {
            10.0
        } else {
            16.0
        });
        // With a key, the field is there only for its PIN.
        let shows_field = !self.key || self.pin;
        let label = if self.key {
            text::pin()
        } else {
            text::password()
        };
        let field = self.field.show(ui, look, editing && shows_field, &label);
        // The window opens with the field focused, and the field is all a
        // screen reader then reads out. Who is asking for what goes with it.
        let asked = self.spoken();
        ui.ctx().accesskit_node_builder(field.id, |node| {
            node.set_description(asked);
        });
        // The password field is where typing goes unless the user moved to
        // another control: at the start, after a wrong password, and when
        // focus was dropped by a click on nothing or by the window losing it.
        let nothing_focused = ui.memory(|memory| memory.focused().is_none());
        if editing && shows_field && (self.focus_field || nothing_focused) {
            field.request_focus();
            self.focus_field = false;
        }

        let status = match self.state {
            State::Checking if self.key => Some(match &self.key_note {
                KeyNote::Insert => (text::key_insert(), palette.text),
                _ => (text::key_touch(), palette.text),
            }),
            State::Checking => Some((text::checking(), palette.muted)),
            State::Throttled(until) => {
                let left = until.saturating_duration_since(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_millis(250));
                Some((text::throttled(left.as_secs() + 1), palette.error))
            }
            State::Editing if self.key => Some(match &self.key_note {
                KeyNote::Failed(TokenError::PinRequired) => (text::key_pin(), palette.text),
                KeyNote::Failed(why) => (why.to_string(), palette.error),
                KeyNote::Needed => (text::key_needed(), palette.text),
                _ => (text::key_ready(&self.request), palette.muted),
            }),
            State::Editing if self.wrong => Some((text::wrong_password(), palette.error)),
            State::Editing => {
                let left = self.deadline.saturating_duration_since(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_secs(1));
                (left <= Duration::from_secs(30))
                    .then(|| (text::closes_in(left.as_secs()), palette.muted))
            }
        };
        // The line is always there, so the window keeps its height as
        // messages come and go.
        ui.add_space(7.0);
        let (line, color) = status.unwrap_or((" ".to_owned(), palette.bg));
        ui.label(RichText::new(line).size(SMALL).color(color));
        ui.add_space(12.0);

        let (no, yes) = match self.request.what {
            PromptWhat::Unlock => (text::cancel(), text::unlock()),
            PromptWhat::Access(_) => (text::deny(), text::allow()),
        };
        let ready = editing && (!shows_field || !self.field.is_empty());
        let mut submit =
            ready && field.has_focus() && ui.input(|input| input.key_pressed(Key::Enter));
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
                        editing,
                        egui::Button::new(RichText::new(other).size(SMALL)).frame(false),
                    )
                })
                .inner;
            if switch.clicked() {
                self.key = !self.key;
                self.pin = false;
                self.key_note = KeyNote::Ready;
                self.wrong = false;
                self.field.clear();
                self.focus_field = true;
            }
            ui.add_space(8.0);
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let width = (ui.available_width() - 10.0) / 2.0;
            cancel |= widgets::button(ui, look, &no, false, true, width).clicked();
            submit |= widgets::button(ui, look, &yes, true, ready, width).clicked();
        });

        if cancel {
            Action::Cancel
        } else if submit {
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
/// The width is [`WIDTH`] unless the choice of lifetimes needs more to keep
/// each of its labels on one line.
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
    let mut width = WIDTH;
    let mut height = 0.0;
    // The first pass loads the fonts the widths are measured in. Wrapped,
    // centred text settles on the second pass after the width is known.
    for pass in 0..3 {
        let mut view = View::new(
            request.clone(),
            fonts.strong,
            name.to_owned(),
            Face::Letter('a'),
            false,
            width,
        );
        let mut output = ctx.run_ui(input(width), |ui| {
            if pass == 0 && request.lifetimes.len() > 1 {
                let look = Look {
                    palette: Palette::of(ui),
                    strong: fonts.strong,
                };
                let needed = widgets::lifetimes_width(ui, &look, &request.lifetimes);
                width = width.max((needed + 2.0 * MARGIN).ceil());
            }
            height = view.show(ui).1;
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
fn home_as_tilde(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let home = home.trim_end_matches('/');
    match path.strip_prefix(home) {
        Some(rest) if !home.is_empty() && rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_owned(),
    }
}

/// The program's path with the script after it on one line where both fit
/// whole, else each on a line of its own, shortened to fit.
fn path_lines(ui: &Ui, exe: &str, script: Option<&str>) -> Vec<String> {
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
fn path_font() -> egui::FontId {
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
