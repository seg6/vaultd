//! Desktop component library. Layout is in points, text is measured in the
//! active typeface and interactive surfaces use egui's focus and input model.

mod icons;
mod tokens;
use eframe::egui::{self, Color32 as Color, *};
pub use icons::*;
pub use tokens::*;
use vault_prompt::theme;

pub fn install(ctx: &Context, theme: Option<Theme>) {
    icons::install_icons(ctx);
    let fonts = theme::Fonts::find(theme);
    fonts.install(ctx);
    ctx.data_mut(|d| d.insert_temp(Id::unique("strong"), fonts.strong));
    ctx.all_styles_mut(|s| {
        let p = palette(s.visuals.dark_mode);
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(BODY));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(SMALL));
        s.spacing.item_spacing = vec2(8., 0.);
        s.spacing.interact_size.y = TOOL_HEIGHT;
        s.spacing.button_padding = vec2(11., 7.);
        s.spacing.scroll = egui::style::ScrollStyle {
            bar_outer_margin: SCROLL_INSET,
            bar_width: SCROLL_WIDTH,
            floating_width: 5.,
            handle_min_length: 32.,
            active_background_opacity: 0.,
            interact_background_opacity: 0.,
            dormant_handle_opacity: 0.28,
            active_handle_opacity: 0.4,
            interact_handle_opacity: 0.65,
            ..egui::style::ScrollStyle::floating()
        };
        s.visuals.override_text_color = Some(p.fg);
        s.visuals.extreme_bg_color = p.input;
        s.visuals.window_fill = p.card;
        s.visuals.window_stroke = Stroke::new(1., p.line);
        s.visuals.selection.bg_fill = p.tint;
        s.visuals.selection.stroke = Stroke::new(1., p.accent);
        let w = &mut s.visuals.widgets;
        for (v, bg, stroke) in [
            (&mut w.inactive, p.raise, p.line),
            (&mut w.hovered, p.hover, p.accent),
            (&mut w.active, p.focus, p.accent),
            (&mut w.open, p.focus, p.accent),
        ] {
            v.bg_fill = bg;
            v.weak_bg_fill = bg;
            v.bg_stroke = Stroke::new(1., stroke);
            v.fg_stroke = Stroke::new(1., p.fg);
            v.corner_radius = RADIUS.into();
            v.expansion = 0.;
        }
    })
}

pub fn text(ui: &Ui, s: impl Into<String>, size: f32, weight: u16, color: Color) -> RichText {
    let t = RichText::new(s).size(size).color(color);
    if weight < 500 {
        return t;
    }
    match ui
        .ctx()
        .data(|d| d.get_temp::<theme::Strong>(Id::unique("strong")))
    {
        Some(theme::Strong::Face) => t.family(FontFamily::Name("semibold".into())),
        _ => t.variation("wght", weight as f32),
    }
}

pub fn bold(ui: &Ui, s: impl Into<String>, size: f32) -> RichText {
    text(ui, s, size, 630, colors(ui).fg)
}

pub fn mono(s: impl Into<String>, color: Color) -> RichText {
    RichText::new(s).monospace().size(CAPTION).color(color)
}

pub fn measured(ui: &Ui, t: RichText) -> f32 {
    WidgetText::from(t)
        .into_galley(
            ui,
            Some(TextWrapMode::Extend),
            f32::INFINITY,
            TextStyle::Body,
        )
        .size()
        .x
}

pub fn put(ui: &Ui, r: Rect, align: Align, t: RichText) {
    if r.width() < 1. || !ui.is_rect_visible(r) {
        return;
    }
    let galley = WidgetText::from(t).into_galley(
        ui,
        Some(TextWrapMode::Truncate),
        r.width(),
        TextStyle::Body,
    );
    let at = Align2([align, Align::Center])
        .align_size_within_rect(galley.size(), r)
        .min;
    ui.painter_at(r).galley(at, galley, colors(ui).fg);
}

pub fn band(ui: &mut Ui, h: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover())
        .0
}

pub fn slice(r: Rect, left: f32, right: f32) -> Rect {
    Rect::from_min_max(
        pos2(r.left() + left, r.top()),
        pos2(r.right() - right, r.bottom()),
    )
}

pub fn start(r: Rect, w: f32) -> Rect {
    Rect::from_min_size(r.min, vec2(w, r.height()))
}

pub fn end(r: Rect, w: f32) -> Rect {
    Rect::from_min_size(pos2(r.right() - w, r.top()), vec2(w, r.height()))
}

pub fn hline(ui: &Ui, r: Rect) {
    ui.painter()
        .hline(r.x_range(), r.bottom(), Stroke::new(1., colors(ui).rule));
}

pub fn paragraph(ui: &mut Ui, s: impl Into<String>) {
    ui.add(Label::new(text(ui, s, SMALL, 400, colors(ui).sub).line_height(Some(20.))).wrap());
}

pub fn message(ui: &mut Ui, s: &str) {
    ui.add_space(12.);
    ui.add(Label::new(text(ui, s, SMALL, 500, colors(ui).red)).wrap());
}

pub fn caption(ui: &mut Ui, s: &str) {
    let r = band(ui, 25.);
    put(
        ui,
        r.translate(vec2(0., -3.)),
        Align::LEFT,
        text(ui, s, SMALL, 560, colors(ui).fg),
    );
}

pub fn heading(ui: &mut Ui, title: &str) -> Rect {
    ui.add_space(18.);
    let r = band(ui, 25.);
    put(ui, r, Align::LEFT, bold(ui, title, BODY));
    ui.add_space(8.);
    r
}

pub fn section(ui: &mut Ui, title: &str) -> Rect {
    ui.add_space(25.);
    let r = band(ui, 28.);
    put(ui, r, Align::LEFT, bold(ui, title, SECTION));
    ui.add_space(11.);
    r
}

pub fn hit(ui: &mut Ui, r: Rect, label: &str) -> Response {
    let resp = ui
        .interact(r, ui.next_auto_id(), Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand);
    ui.skip_ahead_auto_ids(1);
    resp.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), label));
    if resp.has_focus() {
        ui.painter().rect_stroke(
            r.expand(1.),
            RADIUS,
            Stroke::new(1., colors(ui).accent),
            StrokeKind::Outside,
        );
    }
    resp
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Normal,
    Primary,
    Link,
    Danger,
    Bare,
}

pub struct Button<'a> {
    label: &'a str,
    kind: Kind,
    icon: Option<Icon>,
    enabled: bool,
    icon_only: bool,
}

impl<'a> Button<'a> {
    pub fn new(label: &'a str) -> Self {
        Self {
            label,
            kind: Kind::Normal,
            icon: None,
            enabled: true,
            icon_only: false,
        }
    }

    pub fn primary(label: &'a str) -> Self {
        Self::new(label).kind(Kind::Primary)
    }

    pub fn link(label: &'a str) -> Self {
        Self::new(label).kind(Kind::Link)
    }

    pub fn symbol(icon: Icon, label: &'a str) -> Self {
        Self {
            icon_only: true,
            ..Self::new(label).icon(icon)
        }
    }

    pub fn kind(mut self, k: Kind) -> Self {
        self.kind = k;
        self
    }

    pub fn icon(mut self, i: Icon) -> Self {
        self.icon = Some(i);
        self
    }

    pub fn enabled(mut self, b: bool) -> Self {
        self.enabled = b;
        self
    }

    pub fn width(&self, ui: &Ui) -> f32 {
        if self.icon_only {
            return TOOL_HEIGHT;
        }
        (measured(ui, text(ui, self.label, SMALL, 570, colors(ui).fg))
            + if self.icon.is_some() { 24. } else { 0. }
            + if self.kind == Kind::Link { 14. } else { 28. })
        .ceil()
    }

    pub fn right(&self, ui: &mut Ui, r: Rect) -> bool {
        self.at(ui, end(r, self.width(ui)))
    }

    pub fn left(&self, ui: &mut Ui, r: Rect) -> bool {
        self.at(ui, start(r, self.width(ui)))
    }

    pub fn at(&self, ui: &mut Ui, r: Rect) -> bool {
        let p = colors(ui);
        let enabled = self.enabled && ui.is_enabled();
        let resp = enabled.then(|| hit(ui, r, self.label));
        let hovered = resp.as_ref().is_some_and(|x| x.hovered());
        let (bg, line, fg) = match self.kind {
            Kind::Primary => (
                if hovered { p.bluehi } else { p.blue },
                Color::from_white_alpha(18),
                Color::WHITE,
            ),
            Kind::Link | Kind::Bare => (
                if hovered { p.hover } else { Color::TRANSPARENT },
                Color::TRANSPARENT,
                if self.kind == Kind::Link {
                    p.accent
                } else {
                    p.sub
                },
            ),
            _ => (
                if hovered { p.hover } else { p.raise },
                p.line,
                if self.kind == Kind::Danger {
                    p.red
                } else if self.icon_only {
                    p.sub
                } else {
                    p.fg
                },
            ),
        };
        let dim = |c: Color| if enabled { c } else { c.gamma_multiply(0.45) };
        ui.painter().rect(
            r,
            RADIUS,
            dim(bg),
            Stroke::new(1., dim(line)),
            StrokeKind::Inside,
        );
        let t = text(ui, self.label, SMALL, 570, dim(fg));
        if let Some(i) = self.icon {
            let offset = if self.icon_only {
                0.
            } else {
                (measured(ui, t.clone()) + 8.) / 2.
            };
            icon(
                ui,
                r.center() - vec2(offset, 0.),
                i,
                if self.icon_only { 18. } else { 16. },
                dim(fg),
            );
        }
        if !self.icon_only {
            put(
                ui,
                slice(r, if self.icon.is_some() { 24. } else { 0. }, 0.),
                Align::Center,
                t,
            )
        }
        resp.is_some_and(|x| {
            if self.icon_only {
                x.on_hover_text(self.label)
            } else {
                x
            }
            .clicked()
        })
    }
}

pub fn actions(ui: &mut Ui) -> Rect {
    ui.add_space(21.);
    band(ui, 37.)
}

pub fn tabs(ui: &mut Ui, labels: &[&str], value: &mut usize) {
    let p = colors(ui);
    let mut r = band(ui, 41.);
    hline(ui, r);
    for (i, s) in labels.iter().enumerate() {
        let t = text(
            ui,
            *s,
            BODY,
            550,
            if *value == i { p.accent } else { p.sub },
        );
        let rect = start(r, measured(ui, t.clone()).ceil() + 2.);
        let resp = hit(ui, rect, s);
        if resp.clicked() {
            *value = i
        }
        put(ui, rect, Align::Center, t);
        if *value == i || resp.hovered() {
            ui.painter().hline(
                rect.x_range(),
                rect.bottom(),
                Stroke::new(2., if *value == i { p.accent } else { p.line }),
            );
        }
        r = slice(r, rect.width() + 26., 0.);
    }
}

pub fn steps(ui: &mut Ui, n: usize) {
    let p = colors(ui);
    let r = band(ui, 26.);
    let w = (r.width() + 5.) / 5.;
    for (i, label) in ["Secret", "App", "Detect", "Connect", "Retry"]
        .iter()
        .enumerate()
    {
        let cell = start(r, w - 5.).translate(vec2(w * i as f32, 0.));
        ui.painter().rect_filled(
            Rect::from_min_size(cell.min, vec2(cell.width(), 3.)),
            0,
            if n == i {
                p.accent
            } else if n > i {
                p.blue
            } else {
                p.line
            },
        );
        put(
            ui,
            cell.translate(vec2(1., 5.)),
            Align::LEFT,
            text(
                ui,
                *label,
                12.,
                if n == i { 640 } else { 530 },
                if n == i {
                    p.accent
                } else if n > i {
                    p.sub
                } else {
                    p.muted
                },
            ),
        );
    }
    ui.add_space(21.);
}

/// A card uses an inset surface inside a dialog and a raised one on the page.
pub fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    let p = colors(ui);
    let modal = ui.layer_id().order == Order::Foreground;
    Frame::new()
        .fill(if modal { p.bg } else { p.card })
        .stroke(Stroke::new(1., if modal { p.line } else { p.rule }))
        .corner_radius(11)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
}

pub fn divider(ui: &mut Ui) {
    let r = band(ui, 1.);
    hline(ui, r);
}

pub fn info(ui: &mut Ui, msg: &str) {
    let p = colors(ui);
    ui.add_space(15.);
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(1., p.rule))
        .corner_radius(10)
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(17., 20.), Sense::hover());
                icon(ui, r.center(), Icon::Info, 16., p.accent);
                paragraph(ui, msg);
            });
        });
}

pub fn pair(ui: &Ui, r: Rect, name: &str, sub: &str) {
    let p = colors(ui);
    put(
        ui,
        r.translate(vec2(0., -10.)),
        Align::LEFT,
        bold(ui, name, BODY),
    );
    put(
        ui,
        r.translate(vec2(0., 10.)),
        Align::LEFT,
        text(ui, sub, CAPTION, 400, p.muted),
    );
}

pub fn row(ui: &mut Ui, m: Mark<'_>, name: &str, sub: &str, action: &str) -> bool {
    let modal = ui.layer_id().order == Order::Foreground;
    let r = band(ui, if modal { 63. } else { 69. });
    let size = if modal { 32. } else { 36. };
    let inset = if modal { 14. } else { 17. };
    let inner = slice(r, inset, inset);
    mark(ui, start(inner, size).center(), m, size);
    let btn = Button::link(action);
    let width = if action.is_empty() { 0. } else { btn.width(ui) };
    pair(ui, slice(inner, size + 12., width), name, sub);
    let tip = format!("{name}\n{sub}");
    ui.interact(slice(inner, 0., width), ui.next_auto_id(), Sense::hover())
        .on_hover_text(tip);
    ui.skip_ahead_auto_ids(1);
    !action.is_empty()
        && btn.right(
            ui,
            Rect::from_center_size(inner.center(), vec2(inner.width() + 8., 28.)),
        )
}

/// Security-related values can be long. Wrap both columns instead of eliding
/// paths, digests or attributes the user needs to distinguish.
pub fn field(ui: &mut Ui, label: &str, value: &str, code: bool) {
    let p = colors(ui);
    let modal = ui.layer_id().order == Order::Foreground;
    let pad = if modal { 14. } else { 17. };
    let width = ui.available_width() - 2. * pad;
    let cell = |t: RichText, w| {
        WidgetText::from(t).into_galley(ui, Some(TextWrapMode::Wrap), w, TextStyle::Body)
    };
    let a = cell(text(ui, label, SMALL, 400, p.sub), width * 0.42);
    let b = cell(
        if code {
            mono(value, p.fg)
        } else {
            text(ui, value, BODY, 400, p.fg)
        },
        width - a.size().x - 16.,
    );
    let height = (a.size().y.max(b.size().y) + 18.).max(if modal { 39. } else { 45. });
    let r = band(ui, height);
    for (g, right) in [(a, false), (b, true)] {
        let at = pos2(
            if right {
                r.right() - pad - g.size().x
            } else {
                r.left() + pad
            },
            r.center().y - g.size().y / 2.,
        );
        ui.painter().galley(at, g, p.fg);
    }
}

pub fn input(ui: &mut Ui, r: Rect, value: &mut String, hint: &str, search: bool) -> Response {
    let p = colors(ui);
    ui.painter().rect_filled(r, RADIUS, p.input);
    if search {
        icon(
            ui,
            r.left_center() + vec2(17., 0.),
            Icon::Search,
            16.,
            p.muted,
        )
    }
    let inner = slice(r, if search { 34. } else { 11. }, 10.);
    let resp = ui.put(
        inner,
        TextEdit::singleline(value)
            .margin(0)
            .frame(Frame::NONE)
            .align(Align2::LEFT_CENTER)
            .desired_width(inner.width())
            .hint_text(text(ui, hint, SMALL, 400, p.muted))
            .font(FontId::proportional(if search { SMALL } else { BODY })),
    );
    // Metadata edits must not be recoverable by undo in a different
    // dialog or after locking and verifying again.
    if let Some(mut state) = TextEdit::load_state(ui.ctx(), resp.id) {
        state.clear_undoer();
    }
    ui.painter().rect_stroke(
        r,
        RADIUS,
        Stroke::new(1., if resp.has_focus() { p.accent } else { p.line }),
        StrokeKind::Inside,
    );
    resp
}

pub fn select<T: PartialEq>(
    ui: &mut Ui,
    id: &str,
    value: &mut T,
    options: impl IntoIterator<Item = (T, String)>,
) {
    let opts: Vec<_> = options.into_iter().collect();
    let selected = opts
        .iter()
        .find(|(k, _)| k == value)
        .map_or("Choose", |(_, s)| s)
        .to_owned();
    let p = colors(ui);
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = FIELD_HEIGHT;
        ui.visuals_mut().widgets.inactive.weak_bg_fill = p.input;
        ui.visuals_mut().widgets.inactive.bg_fill = p.input;
        ComboBox::from_id_salt(id)
            .width(ui.available_width())
            .truncate()
            .selected_text(text(ui, selected, 13.5, 500, p.fg))
            .icon(move |ui, r, _, _| {
                let m = r.center();
                ui.painter().add(Shape::line(
                    vec![m - vec2(4., 2.), m + vec2(0., 2.), m + vec2(4., -2.)],
                    Stroke::new(1.3, p.fg),
                ));
            })
            .show_ui(ui, |ui| {
                ui.spacing_mut().interact_size.y = 31.;
                for (k, name) in opts {
                    ui.selectable_value(value, k, name);
                }
            });
    });
}

pub fn segment(ui: &mut Ui, options: &[(Icon, &str)], value: &mut usize) {
    let p = colors(ui);
    let r = band(ui, 45.);
    ui.painter().rect_filled(r, 10, p.input);
    let w = (r.width() - 4.) / options.len() as f32;
    for (i, (pic, name)) in options.iter().enumerate() {
        let c = start(r.shrink(4.), w - 4.).translate(vec2(w * i as f32, 0.));
        let resp = hit(ui, c, name);
        if resp.clicked() {
            *value = i;
        }
        let active = *value == i;
        if active || resp.hovered() {
            ui.painter()
                .rect_filled(c, RADIUS, if active { p.focus } else { p.hover });
        }
        let color = if active { p.accent } else { p.sub };
        let t = text(ui, *name, SMALL, 560, color);
        icon(
            ui,
            c.center() - vec2((measured(ui, t.clone()) + 7.) / 2., 0.),
            *pic,
            16.,
            color,
        );
        put(ui, slice(c, 23., 0.), Align::Center, t);
    }
}

pub fn dialog(
    ctx: &Context,
    id: Id,
    width: f32,
    title: &str,
    busy: bool,
    body: impl FnOnce(&mut Ui),
) -> bool {
    let p = palette(ctx.global_style().visuals.dark_mode);
    let flow = width == FLOW_WIDTH;
    let margin = if flow { 24 } else { 22 };
    let frame = Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1., p.line))
        .corner_radius(15)
        .inner_margin(Margin {
            right: margin - SCROLL_GUTTER,
            ..Margin::same(margin)
        })
        .shadow(Shadow {
            offset: [0, 12],
            blur: 58,
            spread: 0,
            color: Color::from_black_alpha(95),
        });
    let mut close = false;
    let area = Modal::default_area(id).default_size(vec2(width, ctx.content_rect().height() - 28.));
    let modal = Modal::new(id)
        .area(area)
        .frame(frame)
        .backdrop_color(Color::from_rgba_unmultiplied(7, 9, 13, 176))
        .show(ctx, |ui| {
            if busy {
                ui.disable()
            }
            let w = width.min(ctx.content_rect().width() - 28.) - 2. * (margin as f32 + 1.);
            // Give the scroll bar part of the existing right padding. The
            // form stays the same width when its contents start to overflow.
            ui.set_width(w + f32::from(SCROLL_GUTTER));
            ui.set_max_height(ctx.content_rect().height() - 76.);
            if !title.is_empty() {
                let header = start(band(ui, 35.), w);
                put(
                    ui,
                    slice(header, 0., 36.),
                    Align::LEFT,
                    bold(ui, title, if flow { 21. } else { TITLE }),
                );
                close = Button::symbol(Icon::Close, "Close")
                    .kind(Kind::Bare)
                    .right(ui, header);
                ui.add_space(if flow { 15. } else { 18. });
            }
            ScrollArea::vertical()
                .id_salt(id)
                .content_margin(Margin {
                    right: SCROLL_GUTTER,
                    ..Margin::ZERO
                })
                .max_height((ctx.content_rect().height() - 138.).max(200.))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.set_width(w);
                    body(ui);
                });
        });
    !busy && (close || modal.should_close())
}
