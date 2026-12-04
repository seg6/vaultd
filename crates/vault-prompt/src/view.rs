//! What the prompt shows, apart from the window it is shown in.
//!
//! Keeping the content separate lets it be laid out once off screen to learn
//! its height before any window exists.

use std::time::{Duration, Instant};

use eframe::egui::{
    self, Key, Label, Margin, RichText, TextStyle, TextWrapMode, Ui, WidgetText, vec2,
};
use vaultd_proto::Lifetime;
use vaultd_proto::prompt::{PromptAnswer, PromptRequest, PromptWhat};

use crate::field::PasswordField;
use crate::text;
use crate::theme::{BODY, Fonts, MARGIN, Palette, SMALL, Strong, TITLE, WIDTH};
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
}

impl View {
    pub fn new(
        request: PromptRequest,
        strong: Strong,
        name: String,
        face: Face,
        round: bool,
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
            request,
        }
    }

    /// The request in one breath, for a screen reader: what the headline,
    /// the program's path, the items and the caution say on screen.
    fn spoken(&self) -> String {
        let mut parts = vec![text::title(&self.request, &self.name)];
        parts.push(self.request.subject.exe.clone());
        if let PromptWhat::Access(access) = &self.request.what {
            parts.extend(access.labels.iter().cloned());
            parts.extend(text::unnamed_items(access));
        }
        parts.extend(text::caution(&self.request.subject));
        parts.join(". ")
    }

    /// Whether what is behind the window's corners shows through.
    pub fn round(&self) -> bool {
        self.round
    }

    /// The answer the user has entered. Wipes the field.
    pub fn answer(&mut self) -> PromptAnswer {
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
                ui.set_width(WIDTH - 2.0 * MARGIN);
                action = self.body(ui, &look);
            });
        if ui.input(|input| input.key_pressed(Key::Escape)) {
            action = Action::Cancel;
        }
        (action, laid_out.response.rect.height())
    }

    fn header(&self, ui: &mut Ui, look: &Look) {
        let palette = look.palette;
        ui.vertical_centered(|ui| {
            widgets::face(ui, look, &self.face, &self.name);
            ui.add_space(16.0);
            let title = text::title(&self.request, &self.name);
            let strong = |line: String| look.strong.text(line, TITLE).color(palette.text);
            for line in balanced(ui, &title, strong) {
                ui.add(Label::new(strong(line)).wrap());
            }
            if matches!(self.request.what, PromptWhat::Unlock) {
                ui.add_space(8.0);
                let reason = text::unlock_reason(&self.name);
                ui.add(Label::new(RichText::new(reason).size(BODY).color(palette.muted)).wrap());
            }
            ui.add_space(8.0);
            let exe = shorten_path(ui, &self.request.subject.exe);
            ui.add(
                Label::new(
                    RichText::new(exe)
                        .text_style(TextStyle::Monospace)
                        .color(palette.muted),
                )
                .truncate(),
            );
            ui.add_space(4.0);
            for line in whole_facts(ui, &text::provenance(&self.request)) {
                ui.add(Label::new(RichText::new(line).size(SMALL).color(palette.faint)).wrap());
            }
        });
    }

    fn body(&mut self, ui: &mut Ui, look: &Look) -> Action {
        let palette = look.palette;
        self.header(ui, look);

        if let PromptWhat::Access(access) = &self.request.what {
            ui.add_space(20.0);
            let rest = text::unnamed_items(access);
            let mut rows: Vec<Row<'_>> = access
                .labels
                .iter()
                .map(|label| Row {
                    label,
                    quiet: false,
                    aside: access.collection.as_deref(),
                })
                .collect();
            if let Some(rest) = &rest {
                rows.push(Row {
                    label: rest,
                    quiet: true,
                    aside: None,
                });
            }
            widgets::rows(ui, look, &rows);
        }

        if let Some(caution) = text::caution(&self.request.subject) {
            ui.add_space(10.0);
            widgets::caution(ui, look, &caution);
        }

        let editing = matches!(self.state, State::Editing);
        if self.request.lifetimes.len() > 1 {
            ui.add_space(16.0);
            ui.label(
                RichText::new(text::how_long())
                    .size(SMALL)
                    .color(palette.muted),
            );
            ui.add_space(6.0);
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
            18.0
        });
        let field = self.field.show(ui, look, editing, &text::password());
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
        if editing && (self.focus_field || nothing_focused) {
            field.request_focus();
            self.focus_field = false;
        }

        let status = match self.state {
            State::Checking => Some((text::checking(), palette.muted)),
            State::Throttled(until) => {
                let left = until.saturating_duration_since(Instant::now());
                ui.ctx().request_repaint_after(Duration::from_millis(250));
                Some((text::throttled(left.as_secs() + 1), palette.error))
            }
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
        let ready = editing && !self.field.is_empty();
        let mut submit =
            ready && field.has_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        let mut cancel = false;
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

/// Lays the prompt out without a window and returns the height it needs.
///
/// The window is created at exactly this size and never resized: a Wayland
/// client that changes its own size right after appearing races with the
/// compositor placing it, and a fixed size is also what makes tiling
/// compositors float the window.
pub fn measure(request: &PromptRequest, fonts: &Fonts, name: &str) -> f32 {
    let ctx = egui::Context::default();
    fonts.install(&ctx);
    let face = Face::Letter('a');
    let mut view = View::new(request.clone(), fonts.strong, name.to_owned(), face, false);
    let input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            vec2(WIDTH, 4096.0),
        )),
        ..Default::default()
    };
    let mut height = 0.0;
    // Wrapped, centred text settles on the second pass.
    for _ in 0..2 {
        let mut output = ctx.run_ui(input(), |ui| height = view.show(ui).1);
        // Nothing is drawn from this context, so its textures go unused.
        output.textures_delta.clear();
    }
    height.ceil() + 1.0
}

/// How wide a text is when it is all on one line.
fn width_of(ui: &Ui, text: RichText) -> f32 {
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

/// Puts facts on as few lines as they fit on whole, with a dot between two
/// on the same line. Left to wrap as one text, a line that is a little too
/// long ends up with the last word of a fact on a line by itself.
fn whole_facts(ui: &Ui, facts: &[String]) -> Vec<String> {
    const BETWEEN: &str = " \u{00b7} ";
    let room = ui.available_width();
    let fits = |text: String| width_of(ui, RichText::new(text).size(SMALL)) <= room;
    let mut lines: Vec<String> = Vec::new();
    for fact in facts {
        match lines.last_mut() {
            Some(line) if fits(format!("{line}{BETWEEN}{fact}")) => {
                line.push_str(BETWEEN);
                line.push_str(fact);
            }
            _ => lines.push(fact.clone()),
        }
    }
    lines
}

/// Breaks a text that needs two lines where the two come out most alike in
/// length, and not where the first is full and the second is one word. A
/// text that fits on one line, or needs more than two, is left as it is.
fn balanced(ui: &Ui, text: &str, styled: impl Fn(String) -> RichText) -> Vec<String> {
    let room = ui.available_width();
    let width = |text: String| width_of(ui, styled(text));
    if width(text.to_owned()) <= room {
        return vec![text.to_owned()];
    }
    let words: Vec<&str> = text.split(' ').collect();
    (1..words.len())
        .map(|at| (words[..at].join(" "), words[at..].join(" ")))
        .map(|(first, second)| {
            (
                width(first.clone()).max(width(second.clone())),
                first,
                second,
            )
        })
        .filter(|(longer, ..)| *longer <= room)
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map_or_else(
            || vec![text.to_owned()],
            |(_, first, second)| vec![first, second],
        )
}

/// Fits a path on one line by leaving out directories in the middle. Where a
/// program lives and what it is called both say more than the way between.
fn shorten_path(ui: &Ui, path: &str) -> String {
    let font = TextStyle::Monospace.resolve(ui.style());
    let room = ui.available_width();
    let fits = |text: &str| {
        let galley =
            ui.painter()
                .layout_no_wrap(text.to_owned(), font.clone(), egui::Color32::PLACEHOLDER);
        galley.size().x <= room
    };
    if fits(path) {
        return path.to_owned();
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    for head in (0..=2usize).rev() {
        for tail in (1..parts.len().saturating_sub(head)).rev() {
            let mut short = String::new();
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
