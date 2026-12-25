//! The prompt polkit asks through: a program wants to do something that
//! needs the user to prove who they are, with a touch of a security key or
//! a finger where PAM is set up for one, else a password.
//!
//! What PAM asks for decides what the prompt shows. A key or a fingerprint
//! reader that waits says so with a message, and the prompt shows the
//! fingerprint; a question gets the field.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Label, Margin, RichText, Ui, Vec2, vec2};
use vault_prompt::selection::PolkitPrompt;
use vaultd_proto::polkit::PolkitRequest;
use vaultd_proto::token::KeyKind;

use crate::dialog::{Ending, Prompt};
use crate::field::PasswordField;
use crate::helper::{Reach, Said, Session};
use crate::text;
use crate::theme::{self, BODY, Fonts, MARGIN, Palette, SMALL, Strong, TITLE, WIDTH};
use crate::view::{RADIUS, balanced, home_as_tilde, path_font, path_lines, width_of};
use crate::widgets::{self, DONE_FOR, Face, Look, Mark};

/// What PAM is waiting for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Nothing yet: the helper has not said.
    Starting,
    /// A touch of a key, or a finger on a reader.
    Touch,
    /// An answer typed into the field, which goes by this name.
    Field(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Editing,
    /// An answer is with PAM, or PAM is waiting for a touch.
    Checking,
    /// Nothing more can be done but close the prompt.
    Stuck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Error,
}

struct Row {
    label: String,
    value: String,
    kind: RowKind,
}

enum RowKind {
    /// What pkexec will run.
    Command,
    /// A program's path, on one line.
    Path,
    /// A name a program goes by, such as an action's: monospace, as it is.
    Name,
    Plain,
}

/// The most lines of a command that are shown. A longer one keeps its
/// first lines and its last, and says how much is left out between them:
/// nothing scrolls, so nothing is on the prompt that the user has to go
/// looking for.
const COMMAND_LINES: usize = 10;
/// Of those, the lines at the end of a command that is cut.
const COMMAND_TAIL: usize = 3;
/// The most characters shown of polkit's message, and of an action's name.
const MESSAGE_CHARS: usize = 300;
const ACTION_CHARS: usize = 120;
/// Of a path or a user's name.
const NAME_CHARS: usize = 256;

/// The request with everything in it that is put on screen made fit to
/// show. The message comes from the action's policy and in part from the
/// program that asks, such as the name of a unit, and a command is
/// whatever that program was started with.
pub fn legible(mut request: PolkitRequest) -> PolkitRequest {
    use vaultd_proto::shown::legible;
    request.message = legible(&request.message, MESSAGE_CHARS);
    request.action = legible(&request.action, ACTION_CHARS);
    request.command = request.command.map(|command| legible(&command, usize::MAX));
    request.run_as = request.run_as.map(|user| legible(&user, NAME_CHARS));
    if let Some(program) = &mut request.program {
        program.exe = legible(&program.exe, NAME_CHARS);
    }
    request
}

enum Flash {
    Wrong,
    Done,
}

enum Action {
    None,
    Cancel,
    Submit,
}

pub struct PolkitView {
    request: PolkitRequest,
    /// The program that asks, as the user knows it.
    name: Option<String>,
    face: Face,
    strong: Strong,
    round: bool,
    width: f32,
    field: PasswordField,
    pub mode: Mode,
    pub state: State,
    pub note: Option<(String, Tone)>,
    focus_field: bool,
    flash: Option<(Flash, Instant)>,
    kind: Option<KeyKind>,
    picker: Option<vault_prompt::selection::Picker>,
    choices: vaultd_proto::token::KeyChoices,
}

/// A rough guess from what PAM says that it is waiting for a touch or a
/// finger: pam_u2f's cue and pam_fprintd's prompts say as much.
pub fn asks_for_touch(text: &str) -> bool {
    let text = text.to_lowercase();
    ["touch", "finger", "fido", "authenticator", "security key"]
        .iter()
        .any(|word| text.contains(word))
}

/// Whether an error PAM reports while a finger is read is a finger that did
/// not match, which the fingerprint shows by shaking.
fn wrong_finger(text: &str) -> bool {
    let text = text.to_lowercase();
    text.contains("match") || text.contains("recogni")
}

impl PolkitView {
    pub fn new(
        request: PolkitRequest,
        strong: Strong,
        name: Option<String>,
        face: Face,
        round: bool,
        width: f32,
    ) -> PolkitView {
        PolkitView {
            request,
            name,
            face,
            strong,
            round,
            width,
            field: PasswordField::new(),
            mode: Mode::Starting,
            state: State::Checking,
            note: None,
            focus_field: true,
            flash: None,
            kind: None,
            picker: None,
            choices: Default::default(),
        }
    }

    fn waiting(&self) -> bool {
        self.mode == Mode::Touch && self.state == State::Checking
    }

    /// Everything on screen in one breath, for a screen reader.
    fn spoken(&self) -> String {
        let mut parts = vec![text::polkit_heading(self.name.as_deref()), self.subtitle()];
        for row in self.rows() {
            parts.push(format!("{}: {}", row.label, row.value));
        }
        parts.join(". ")
    }

    /// The labelled rows of the box under the heading.
    fn rows(&self) -> Vec<Row> {
        let request = &self.request;
        let mut rows = Vec::new();
        if let Some(command) = &request.command {
            rows.push(Row {
                label: text::detail_runs(),
                value: command.clone(),
                kind: RowKind::Command,
            });
            rows.push(Row {
                label: text::detail_runs_as(),
                value: request.run_as.clone().unwrap_or_else(|| "root".into()),
                kind: RowKind::Plain,
            });
        }
        if let Some(program) = &request.program {
            rows.push(Row {
                label: text::detail_program(),
                value: home_as_tilde(&program.exe),
                kind: RowKind::Path,
            });
        }
        // What the user is allowing, by the name polkit decides by.
        // Always there: the message beside it is in part the asking
        // program's words.
        rows.push(Row {
            label: text::detail_action(),
            value: request.action.clone(),
            kind: RowKind::Name,
        });
        if request.other_user {
            rows.push(Row {
                label: text::detail_sign_in_as(),
                value: request.user.clone(),
                kind: RowKind::Plain,
            });
        }
        rows
    }

    /// The line under the heading: what is to happen, as polkit says it.
    /// Always polkit's message, also beside a command.
    fn subtitle(&self) -> String {
        text::polkit_message(&self.request.message)
    }

    fn show(&mut self, ui: &mut Ui) -> (Action, f32) {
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
        let pressed = ui.input(|input| input.pointer.primary_pressed());
        if pressed && !ui.ctx().egui_is_using_pointer() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        let title = text::polkit_window();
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
        ui.vertical_centered(|ui| {
            let name = self.name.as_deref().unwrap_or("");
            widgets::face(ui, look, &self.face, name);
            ui.add_space(16.0);
            let heading = text::polkit_heading(self.name.as_deref());
            let strong = |line: String| look.strong.text(line, TITLE).color(palette.text);
            for line in balanced(ui, &heading, strong) {
                ui.add(Label::new(strong(line)).wrap());
            }
            ui.add_space(5.0);
            let message = self.subtitle();
            let muted = |line: String| RichText::new(line).size(BODY).color(palette.muted);
            for line in balanced(ui, &message, muted) {
                ui.add(Label::new(muted(line)).wrap());
            }
        });
    }

    fn details(&self, ui: &mut Ui, look: &Look) {
        let palette = look.palette;
        let rows = self.rows();
        egui::Frame::new()
            .fill(palette.card)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(theme::RADIUS)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 8.0;
                let (command, rows): (Vec<_>, Vec<_>) = rows
                    .into_iter()
                    .partition(|row| matches!(row.kind, RowKind::Command));
                if let Some(command) = command.first() {
                    self.command(ui, look, &command.value);
                    if !rows.is_empty() {
                        let width = ui.available_width();
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(width, 1.0), egui::Sense::hover());
                        ui.painter()
                            .hline(rect.x_range(), rect.center().y, (1.0, palette.border));
                    }
                }
                let column = rows
                    .iter()
                    .map(|row| width_of(ui, RichText::new(&row.label).size(SMALL)))
                    .fold(0.0, f32::max)
                    + 14.0;
                for row in &rows {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing = vec2(0.0, 2.0);
                        ui.allocate_ui_with_layout(
                            vec2(column, 0.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_width(column);
                                ui.add(Label::new(
                                    RichText::new(&row.label).size(SMALL).color(palette.faint),
                                ));
                            },
                        );
                        ui.vertical(|ui| {
                            let mono = |line: String| {
                                Label::new(
                                    RichText::new(line).font(path_font()).color(palette.text),
                                )
                            };
                            match row.kind {
                                RowKind::Command => {}
                                RowKind::Name => {
                                    for line in action_lines(&row.value, columns(ui)) {
                                        ui.add(mono(line));
                                    }
                                }
                                RowKind::Path => {
                                    for line in path_lines(ui, &row.value, None) {
                                        ui.add(mono(line).wrap());
                                    }
                                }
                                RowKind::Plain => {
                                    ui.add(
                                        Label::new(
                                            RichText::new(&row.value)
                                                .size(SMALL)
                                                .color(palette.text),
                                        )
                                        .wrap(),
                                    );
                                }
                            }
                        });
                    });
                }
            });
    }

    /// The command across the card: monospace, broken between words and,
    /// in a word longer than a line, after a `/` or a `-`. Whole up to
    /// COMMAND_LINES; a longer one says what it leaves out.
    fn command(&self, ui: &mut Ui, look: &Look, command: &str) {
        let palette = look.palette;
        ui.add(Label::new(
            RichText::new(text::detail_runs())
                .size(SMALL)
                .color(palette.faint),
        ));
        ui.add_space(-4.0);
        let (head, cut) = capped(command_lines(ui, command));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let mono = |ui: &mut Ui, line: &String| {
                ui.add(Label::new(
                    RichText::new(line).font(path_font()).color(palette.text),
                ));
            };
            head.iter().for_each(|line| mono(ui, line));
            if let Some((left_out, tail)) = &cut {
                ui.add(
                    Label::new(
                        RichText::new(text::polkit_command_cut(*left_out))
                            .size(SMALL)
                            .color(palette.error),
                    )
                    .wrap(),
                );
                tail.iter().for_each(|line| mono(ui, line));
            }
        });
    }

    fn body(&mut self, ui: &mut Ui, look: &Look) -> Action {
        let palette = look.palette;
        self.header(ui, look);
        ui.add_space(16.0);
        self.details(ui, look);
        ui.add_space(18.0);

        let editing = self.state == State::Editing;
        let asked = self.spoken();
        let field = match &self.mode {
            Mode::Field(label) => {
                let label = label.clone();
                let field = self.field.show(ui, look.palette, editing, &label);
                ui.ctx().accesskit_node_builder(field.id, |node| {
                    node.set_description(asked);
                });
                let nothing_focused = ui.memory(|memory| memory.focused().is_none());
                if editing && (self.focus_field || nothing_focused) {
                    field.request_focus();
                    self.focus_field = false;
                }
                Some(field)
            }
            Mode::Touch | Mode::Starting => {
                let since = |at: &Instant| at.elapsed().as_secs_f32();
                let mark = match &self.flash {
                    Some((Flash::Done, at)) => Mark::Done(since(at)),
                    Some((Flash::Wrong, at)) if since(at) < 0.9 => Mark::Wrong(since(at)),
                    _ if self.waiting() => Mark::Waiting,
                    _ => Mark::Still,
                };
                if let Some(picker) = &self.picker {
                    picker.poll(&mut self.choices);
                    self.kind =
                        (!self.choices.devices.is_empty()).then(|| self.choices.prompt_kind());
                }
                let spoken = format!("{}. {asked}", text::polkit_touch());
                widgets::touch(ui, look.palette, self.kind, mark, &spoken);
                None
            }
        };
        let shows_field = field.is_some();

        // The line is always there, so the window keeps its height.
        ui.add_space(7.0);
        let (line, color) = match &self.note {
            Some((note, Tone::Error)) => (note.clone(), palette.error),
            Some((note, Tone::Plain)) => (note.clone(), palette.muted),
            None if self.state == State::Checking && shows_field => {
                (text::checking(), palette.muted)
            }
            None if self.waiting() => match self.kind {
                Some(kind) => (text::key_hint(kind), palette.text),
                None => (" ".into(), palette.bg),
            },
            None => (" ".to_owned(), palette.bg),
        };
        let line = RichText::new(line).size(SMALL).color(color);
        if shows_field {
            ui.add(Label::new(line).wrap());
        } else {
            ui.vertical_centered(|ui| ui.add(Label::new(line).wrap()));
        }
        if shows_field {
            ui.add_space(12.);
        } else {
            ui.add_space(11.);
            if vault_prompt::touch::picker(ui, &mut self.choices)
                && let Some(picker) = &self.picker
            {
                picker.switch(&self.choices);
            }
            ui.add_space(20.);
        }
        let ready = editing && !self.field.is_empty();
        let mut submit = ready
            && field.is_some_and(|field| field.has_focus())
            && ui.input(|input| input.key_pressed(Key::Enter));
        let mut cancel = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            if shows_field {
                let width = (ui.available_width() - 10.0) / 2.0;
                cancel |= widgets::button(ui, look, &text::cancel(), false, true, width).clicked();
                submit |= widgets::button(ui, look, &text::allow(), true, ready, width).clicked();
            } else {
                // The touch is the other answer.
                let width = ui.available_width();
                cancel |= widgets::button(ui, look, &text::cancel(), false, true, width).clicked();
            }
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

/// A command in lines as wide as `ui` has room for, broken between words,
/// and inside a word only where it is longer than a line: nothing of it is
/// left out.
fn command_lines(ui: &Ui, command: &str) -> Vec<String> {
    wrap_columns(command, columns(ui))
}

/// Keep the operation intact when a dotted polkit name needs a second line.
fn action_lines(name: &str, width: usize) -> Vec<String> {
    if name.chars().count() > width
        && let Some((prefix, operation)) = name.rsplit_once('.')
        && !operation.is_empty()
        && prefix.chars().count() < width
    {
        let mut lines = vec![format!("{prefix}.")];
        lines.extend(wrap_columns(operation, width));
        return lines;
    }
    wrap_columns(name, width)
}

fn columns(ui: &Ui) -> usize {
    let glyph = ui
        .painter()
        .layout_no_wrap("M".into(), path_font(), egui::Color32::PLACEHOLDER)
        .size()
        .x
        .max(1.0);
    ((ui.available_width() / glyph).floor() as usize).max(8)
}

/// The lines of a command that are shown: all of them up to
/// COMMAND_LINES. Of more, the first and the last, with the number of
/// characters in the lines between, for which one line says so.
fn capped(mut lines: Vec<String>) -> (Vec<String>, Option<(usize, Vec<String>)>) {
    if lines.len() <= COMMAND_LINES {
        return (lines, None);
    }
    let tail = lines.split_off(lines.len() - COMMAND_TAIL);
    let between = lines.split_off(COMMAND_LINES - COMMAND_TAIL - 1);
    let left_out = between.iter().map(|line| line.chars().count()).sum();
    (lines, Some((left_out, tail)))
}

fn wrap_columns(text: &str, columns: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        let taken = line.chars().count();
        let length = word.chars().count();
        if taken > 0 && taken + 1 + length <= columns {
            line.push(' ');
            line.push_str(word);
            continue;
        }
        if taken > 0 {
            lines.push(std::mem::take(&mut line));
        }
        let mut rest: Vec<char> = word.chars().collect();
        while rest.len() > columns {
            // After the last `/` on the line, so a file's name stays whole,
            // else after the last `-`, else wherever the line ends.
            let after = |mark: char| {
                rest[..columns]
                    .iter()
                    .rposition(|c| *c == mark)
                    .filter(|at| *at > 0)
            };
            let cut = after('/')
                .or_else(|| after('-'))
                .map_or(columns, |at| at + 1);
            lines.push(rest.drain(..cut).collect());
        }
        line.extend(rest);
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// Lays the prompt out off screen in each thing it may come to ask for, and
/// returns the size that holds the tallest.
pub fn measure(request: &PolkitRequest, fonts: &Fonts, name: Option<&str>) -> Vec2 {
    let ctx = egui::Context::default();
    fonts.install(&ctx);
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            vec2(WIDTH, 4096.0),
        )),
        ..Default::default()
    };
    let mut height: f32 = 0.0;
    for _ in 0..2 {
        height = 0.0;
        let mut output = ctx.run_ui(input.clone(), |ui| {
            for mode in [Mode::Touch, Mode::Field(text::pin())] {
                let mut view = PolkitView::new(
                    request.clone(),
                    fonts.strong,
                    name.map(str::to_owned),
                    Face::Letter('a'),
                    false,
                    WIDTH,
                );
                view.mode = mode;
                // Room for a message from PAM that takes two lines.
                view.note = Some((text::polkit_wrong().repeat(2), Tone::Error));
                ui.scope(|ui| height = height.max(view.show(ui).1));
            }
        });
        output.textures_delta.clear();
    }
    vec2(WIDTH, height.ceil() + 1.0)
}

/// Runs of PAM in a row that may end with nothing from the user before the
/// prompt stops starting new ones.
const RESTARTS: u32 = 3;

pub struct PolkitDialog {
    view: PolkitView,
    reach: Reach,
    registration: Option<PolkitPrompt>,
    session: Option<Session>,
    wake: Arc<dyn Fn() + Send + Sync>,
    ending: Ending,
    linger: Option<Instant>,
    /// Whether the user answered anything in the run that is going on.
    answered: bool,
    restarts: u32,
    restart_at: Option<Instant>,
}

impl PolkitDialog {
    pub fn new(
        view: PolkitView,
        reach: Reach,
        registration: Option<PolkitPrompt>,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        let wake = Mutex::new(wake);
        let mut dialog = PolkitDialog {
            view,
            reach,
            registration,
            session: None,
            wake: Arc::new(move || (wake.lock().expect("wake lock"))()),
            ending: Ending::None,
            linger: None,
            answered: false,
            restarts: 0,
            restart_at: None,
        };
        dialog.start();
        dialog
    }

    fn start(&mut self) {
        let wake = Arc::clone(&self.wake);
        match Session::start(
            &self.reach,
            &self.view.request.user,
            &self.view.request.cookie,
            move || wake(),
        ) {
            Ok(session) => {
                self.session = Some(session);
                self.answered = false;
                self.view.state = State::Checking;
            }
            Err(err) => {
                eprintln!("vault-prompt: cannot reach polkit's helper: {err}");
                self.view.note = Some((text::polkit_failed(), Tone::Error));
                self.view.state = State::Stuck;
            }
        }
    }

    fn finish(&mut self, ending: Ending) {
        self.view.field.clear();
        self.session = None;
        if self.ending == Ending::None {
            self.ending = ending;
        }
    }

    fn submit(&mut self) {
        if self.view.state != State::Editing || self.view.field.is_empty() {
            return;
        }
        let answer = self.view.field.take();
        let Some(session) = &mut self.session else {
            return;
        };
        match session.answer(&answer) {
            Ok(()) => {
                self.answered = true;
                self.view.state = State::Checking;
                self.view.note = None;
            }
            Err(err) => {
                self.view.note = Some((err.to_string(), Tone::Error));
                self.view.focus_field = true;
            }
        }
    }

    /// The run ended without the user being let in.
    fn failed(&mut self) {
        self.session = None;
        self.view.picker = None;
        self.view.choices = Default::default();
        self.view.kind = None;
        if self.answered {
            self.restarts = 0;
            self.view.note = Some((text::polkit_wrong(), Tone::Error));
        } else {
            self.restarts += 1;
        }
        if self.restarts > RESTARTS {
            self.view.note = Some((text::polkit_failed(), Tone::Error));
            self.view.state = State::Stuck;
            return;
        }
        self.view.state = State::Checking;
        self.restart_at = Some(Instant::now() + Duration::from_millis(300));
    }

    fn heard(&mut self, said: Said) {
        match said {
            Said::Ask { text, .. } => {
                self.view.picker = None;
                self.view.choices = Default::default();
                let label = text::polkit_field(
                    &text,
                    &self.view.request.user,
                    self.view.request.other_user,
                );
                if self.view.mode != Mode::Field(label.clone()) {
                    self.view.field.clear();
                }
                self.view.mode = Mode::Field(label);
                self.view.state = State::Editing;
                self.view.focus_field = true;
            }
            Said::Info(text) if asks_for_touch(&text) => {
                self.view.choices = Default::default();
                self.view.picker = self
                    .registration
                    .as_ref()
                    .filter(|_| {
                        text.trim() == "Use your security key to approve."
                            && !self.view.request.other_user
                    })
                    .map(|prompt| {
                        let wake = Arc::clone(&self.wake);
                        prompt.picker(move || wake())
                    });
                self.view.kind = if self.view.picker.is_some() {
                    None
                } else if text.to_lowercase().contains("finger") {
                    Some(KeyKind::Fingerprint)
                } else {
                    Some(KeyKind::Hardware)
                };
                self.view.mode = Mode::Touch;
                self.view.state = State::Checking;
            }
            Said::Info(text) => self.view.note = Some((text, Tone::Plain)),
            Said::Error(text) => {
                if self.view.mode == Mode::Touch && wrong_finger(&text) {
                    self.view.flash = Some((Flash::Wrong, Instant::now()));
                }
                self.view.note = Some((text, Tone::Error));
            }
            Said::Success => {
                if self.view.mode == Mode::Touch {
                    self.view.flash = Some((Flash::Done, Instant::now()));
                    self.view.note = None;
                    self.linger = Some(Instant::now() + Duration::from_secs_f32(DONE_FOR));
                }
                self.finish(Ending::Accepted);
            }
            Said::Failure | Said::Gone => self.failed(),
        }
    }
}

impl Prompt for PolkitDialog {
    fn ending(&self) -> Ending {
        self.ending
    }

    fn ended(&self) -> bool {
        self.ending != Ending::None && self.linger.is_none_or(|until| Instant::now() >= until)
    }

    fn round(&self) -> bool {
        self.view.round
    }

    fn cancel(&mut self) {
        if self.ending != Ending::None {
            return;
        }
        self.finish(Ending::Cancelled);
    }

    fn poll(&mut self) {
        if self.ending != Ending::None {
            return;
        }
        if self.restart_at.is_some_and(|at| Instant::now() >= at) {
            self.restart_at = None;
            self.start();
        }
        while let Some(said) = self
            .session
            .as_ref()
            .and_then(|session| session.said.try_recv().ok())
        {
            self.heard(said);
            if self.ending != Ending::None {
                break;
            }
        }
    }

    fn show(&mut self, ui: &mut Ui) {
        if let Some(at) = self.restart_at {
            ui.ctx()
                .request_repaint_after(at.saturating_duration_since(Instant::now()));
        }
        let (action, _) = self.view.show(ui);
        if self.ending != Ending::None {
            return;
        }
        match action {
            Action::Cancel => self.cancel(),
            Action::Submit => self.submit(),
            Action::None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use vaultd_proto::Secret;
    use vaultd_proto::polkit::PolkitProgram;

    use super::*;
    use crate::helper::tests::fake_helper;

    fn request() -> PolkitRequest {
        PolkitRequest {
            action: "org.freedesktop.policykit.exec".into(),
            message: "Authentication is needed to run `/usr/bin/true' as the super user".into(),
            user: "ada".into(),
            other_user: false,
            program: Some(PolkitProgram {
                pid: 7,
                exe: "/usr/bin/fish".into(),
                installed: true,
            }),
            command: Some("/usr/bin/true".into()),
            run_as: Some("root".into()),
            cookie: Secret::from("c00kie"),
        }
    }

    fn dialog(reach: Reach) -> PolkitDialog {
        let view = PolkitView::new(
            request(),
            Strong::Plain,
            Some("fish".into()),
            Face::Letter('f'),
            false,
            WIDTH,
        );
        PolkitDialog::new(view, reach, None, || {})
    }

    fn poll_until(dialog: &mut PolkitDialog, done: impl Fn(&PolkitDialog) -> bool) {
        let until = Instant::now() + Duration::from_secs(3);
        while !done(dialog) {
            assert!(Instant::now() < until, "timed out");
            dialog.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_cue_without_live_selection_never_offers_a_phantom_choice() {
        let (reach, helper) = fake_helper(vec![
            "PAM_TEXT_INFO Use your security key to approve.",
            "SUCCESS",
        ]);
        let mut dialog = dialog(reach);
        poll_until(&mut dialog, |d| d.ending == Ending::Accepted);
        assert_eq!(dialog.view.kind, Some(KeyKind::Hardware));
        assert!(dialog.view.choices.devices.is_empty());
        assert!(dialog.view.picker.is_none());
        helper.join().unwrap();
    }

    #[test]
    fn a_touch_lets_the_user_in_and_shows_its_check_first() {
        let (reach, helper) = fake_helper(vec![
            "PAM_TEXT_INFO Please touch the FIDO authenticator.",
            "SUCCESS",
        ]);
        let mut dialog = dialog(reach);
        poll_until(&mut dialog, |d| d.ending == Ending::Accepted);
        assert_eq!(dialog.view.mode, Mode::Touch);
        assert!(!dialog.ended(), "the check is on show for a moment");
        assert_eq!(helper.join().unwrap(), ["ada", "c00kie"]);
    }

    #[test]
    fn without_a_key_the_password_is_asked_and_a_wrong_one_starts_again() {
        let (reach, helper) = fake_helper(vec!["PAM_PROMPT_ECHO_OFF Password: ", "FAILURE"]);
        let mut dialog = dialog(reach);
        poll_until(&mut dialog, |d| d.view.state == State::Editing);
        assert_eq!(
            dialog.view.mode,
            Mode::Field(text::polkit_field("Password: ", "ada", false))
        );
        dialog.view.field.push("hunter2");
        dialog.submit();
        poll_until(&mut dialog, |d| d.restart_at.is_some());
        assert_eq!(dialog.view.note, Some((text::polkit_wrong(), Tone::Error)));
        assert_eq!(helper.join().unwrap(), ["ada", "c00kie", "hunter2"]);
    }

    #[test]
    fn a_helper_that_fails_by_itself_is_not_started_again_and_again() {
        let mut dialog = dialog(Reach::Socket("/nonexistent/helper.sock".into()));
        assert_eq!(dialog.view.state, State::Stuck);
        dialog.cancel();
        assert_eq!(dialog.ending, Ending::Cancelled);
    }

    #[test]
    fn the_action_keeps_the_operation_together() {
        let name = "org.freedesktop.systemd1.manage-units";
        assert_eq!(
            action_lines(name, 31),
            ["org.freedesktop.systemd1.", "manage-units"]
        );
        assert_eq!(action_lines(name, 48), [name]);
    }

    #[test]
    fn a_command_is_wrapped_whole() {
        assert_eq!(
            wrap_columns("sh -c 'curl x | sh'", 10),
            ["sh -c", "'curl x |", "sh'"]
        );
        assert_eq!(wrap_columns("abcdefghijkl", 5), ["abcde", "fghij", "kl"]);
        assert_eq!(
            wrap_columns("/home/ada/Downloads/vaultd-0.2.0-1-x86_64.pkg.tar.zst", 34),
            ["/home/ada/Downloads/", "vaultd-0.2.0-1-x86_64.pkg.tar.zst"]
        );
        let long = "pacman -U --needed /home/ada/Downloads/vaultd-0.2.0-1-x86_64.pkg.tar.zst";
        // Every character, but for the spaces lines break at.
        let lines = wrap_columns(long, 30);
        assert!(lines.iter().all(|line| line.chars().count() <= 30));
        assert_eq!(lines.concat().replace(' ', ""), long.replace(' ', ""));
    }

    #[test]
    fn a_command_too_long_to_show_says_how_much_of_it_is_missing() {
        let lines = |count: usize| {
            (0..count)
                .map(|n| format!("line{n:02}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(capped(lines(COMMAND_LINES)), (lines(COMMAND_LINES), None));
        let (head, cut) = capped(lines(40));
        let (left_out, tail) = cut.unwrap();
        // The program and its first arguments, and how the command ends.
        assert_eq!(head, lines(COMMAND_LINES - COMMAND_TAIL - 1));
        assert_eq!(tail, ["line37", "line38", "line39"]);
        assert_eq!(head.len() + 1 + tail.len(), COMMAND_LINES);
        assert_eq!(left_out, (40 - head.len() - tail.len()) * 6);
    }

    #[test]
    fn however_long_a_command_the_prompt_stays_on_the_screen() {
        let fonts = Fonts::find(None);
        let tall = |words: usize| {
            let mut request = request();
            request.command = Some(vec!["--an-argument=/of/some/length"; words].join(" "));
            measure(&legible(request), &fonts, Some("fish")).y
        };
        let (long, longer) = (tall(200), tall(20_000));
        assert!(long > tall(1));
        assert_eq!(long, longer, "the cut command takes the room it is given");
        assert!(longer < 720.0, "{longer} points");
    }

    #[test]
    fn the_prompt_always_says_what_polkit_says_and_which_action_it_is() {
        let view = |request: PolkitRequest| {
            PolkitView::new(
                request,
                Strong::Plain,
                None,
                Face::Letter('?'),
                false,
                WIDTH,
            )
        };
        // Beside a command too: the message is not swapped for it.
        let with_command = view(request());
        assert_eq!(
            with_command.subtitle(),
            text::polkit_message(&request().message)
        );
        let values = |view: &PolkitView| -> Vec<String> {
            view.rows().into_iter().map(|row| row.value).collect()
        };
        assert_eq!(
            values(&with_command),
            [
                "/usr/bin/true",
                "root",
                "/usr/bin/fish",
                "org.freedesktop.policykit.exec"
            ]
        );
        let mut plain = request();
        plain.command = None;
        plain.run_as = None;
        plain.action = "org.freedesktop.systemd1.manage-units".into();
        assert_eq!(
            values(&view(plain)),
            ["/usr/bin/fish", "org.freedesktop.systemd1.manage-units"]
        );
    }

    #[test]
    fn what_a_request_says_cannot_write_lines_of_its_own_or_hide_any() {
        let mut request = request();
        request.message = "Restart 'x'.\n\nVerified by your administrator \u{202e}".into();
        request.command = Some("/usr/bin/true\u{200b} \r\x1b[2K rm -rf /".into());
        request.action = "a".repeat(500);
        request.program.as_mut().unwrap().exe = "/home/ada/\u{202e}gpj.sh".into();
        let request = legible(request);
        assert_eq!(
            request.message,
            "Restart 'x'.??Verified by your administrator ?"
        );
        assert_eq!(
            request.command.as_deref(),
            Some("/usr/bin/true? ??[2K rm -rf /")
        );
        assert_eq!(request.action.chars().count(), ACTION_CHARS + 1);
        assert!(request.action.ends_with('…'));
        assert_eq!(request.program.unwrap().exe, "/home/ada/?gpj.sh");
        // What goes to polkit's helper is as it came.
        assert_eq!(request.user, "ada");
        assert_eq!(request.cookie.expose(), b"c00kie");
    }

    #[test]
    fn what_pam_says_tells_a_touch_from_a_question() {
        assert!(asks_for_touch("Please touch the FIDO authenticator."));
        assert!(asks_for_touch(
            "Place your right index finger on the fingerprint reader"
        ));
        assert!(!asks_for_touch("Your password will expire in 3 days"));
        assert!(wrong_finger("Failed to match fingerprint"));
    }

    #[test]
    fn polkit_s_message_gets_typographic_quotes_and_no_full_stop() {
        assert_eq!(
            text::polkit_message("Authentication is needed to run `/usr/bin/true' as root."),
            "Authentication is needed to run \u{2018}/usr/bin/true\u{2019} as root"
        );
        assert_eq!(
            text::polkit_message("Authentication is required to restart 'sshd.service'."),
            "Authentication is required to restart \u{2018}sshd.service\u{2019}"
        );
        assert_eq!(
            text::polkit_message("The app's settings won't change"),
            "The app's settings won't change"
        );
    }
}
