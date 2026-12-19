//! The prompt as an overlay that keeps the keyboard.
//!
//! A window is the compositor's to treat like any other window: one that
//! opens a moment later is handed the keyboard, and what was meant for the
//! prompt is typed into it. Where the compositor has the layer shell, the
//! prompt is a surface of the overlay layer instead and asks for the
//! keyboard to itself, which the compositor then leaves with it until the
//! surface is gone.
//!
//! The windowing library under eframe has no such surfaces, so this is a
//! small Wayland client of its own that draws the same view with the same
//! painter. Everything is set up before anything is shown: a compositor
//! without the layer shell, or anything else going wrong on the way, still
//! leaves the window to fall back to.

use std::ffi::c_void;
use std::io::Read;
use std::num::NonZeroU32;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use accesskit_unix::Adapter;
use eframe::egui::accesskit::{
    ActionHandler, ActionRequest, ActivationHandler, DeactivationHandler, TreeUpdate,
};

use eframe::egui::{self, Event, PointerButton, Pos2, ViewportId, pos2, vec2};
use eframe::egui_glow::Painter;
use eframe::glow;
use glutin::config::{ConfigTemplateBuilder, GlConfig};
use glutin::context::{
    ContextApi, ContextAttributesBuilder, NotCurrentGlContext, PossiblyCurrentContext,
};
use glutin::display::{Display, DisplayApiPreference, GlDisplay};
use glutin::surface::{GlSurface, Surface, SurfaceAttributesBuilder, SwapInterval, WindowSurface};
use raw_window_handle::{
    RawDisplayHandle, RawWindowHandle, WaylandDisplayHandle, WaylandWindowHandle,
};
use smithay_client_toolkit::compositor::{CompositorHandler, CompositorState};
use smithay_client_toolkit::data_device_manager::data_device::{DataDevice, DataDeviceHandler};
use smithay_client_toolkit::data_device_manager::data_offer::{
    DataOfferHandler, DragOffer, receive_to_fd,
};
use smithay_client_toolkit::data_device_manager::data_source::DataSourceHandler;
use smithay_client_toolkit::data_device_manager::{DataDeviceManagerState, WritePipe};
use smithay_client_toolkit::output::{OutputHandler, OutputState};
use smithay_client_toolkit::reexports::calloop::ping::{Ping, make_ping};
use smithay_client_toolkit::reexports::calloop::{EventLoop, LoopHandle};
use smithay_client_toolkit::reexports::calloop_wayland_source::WaylandSource;
use smithay_client_toolkit::reexports::client::globals::registry_queue_init;
use smithay_client_toolkit::reexports::client::protocol::wl_data_device_manager::DndAction;
use smithay_client_toolkit::reexports::client::protocol::{
    wl_data_device, wl_data_source, wl_keyboard, wl_output, wl_pointer, wl_seat, wl_surface,
    wl_touch,
};
use smithay_client_toolkit::reexports::client::{
    Connection, Dispatch, Proxy, QueueHandle, delegate_noop,
};
use smithay_client_toolkit::reexports::protocols::wp::fractional_scale::v1::client::{
    wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1,
    wp_fractional_scale_v1::{self, WpFractionalScaleV1},
};
use smithay_client_toolkit::reexports::protocols::wp::viewporter::client::{
    wp_viewport::WpViewport, wp_viewporter::WpViewporter,
};
use smithay_client_toolkit::registry::{ProvidesRegistryState, RegistryState};
use smithay_client_toolkit::seat::keyboard::{KeyEvent, KeyboardHandler, Keysym, Modifiers};
use smithay_client_toolkit::seat::pointer::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, CursorIcon, PointerEvent, PointerEventKind, PointerHandler,
    ThemeSpec, ThemedPointer,
};
use smithay_client_toolkit::seat::touch::TouchHandler;
use smithay_client_toolkit::seat::{Capability, SeatHandler, SeatState};
use smithay_client_toolkit::shell::WaylandSurface;
use smithay_client_toolkit::shell::wlr_layer::{
    KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
    LayerSurfaceConfigure,
};
use smithay_client_toolkit::shm::{Shm, ShmHandler};
use smithay_client_toolkit::{
    delegate_compositor, delegate_data_device, delegate_keyboard, delegate_layer, delegate_output,
    delegate_pointer, delegate_registry, delegate_seat, delegate_shm, delegate_touch,
    registry_handlers,
};
use zeroize::Zeroizing;

use crate::dialog::Prompt;
use crate::field;
use crate::keys;

/// How long the compositor is given to answer while setting up.
const SETUP: Duration = Duration::from_secs(2);

/// How long a drawn frame may go unshown before the prompt stops waiting
/// for it. A compositor shows nothing of a surface on an output that is
/// off, and the prompt must still hear the core and the keyboard then.
const STALLED: Duration = Duration::from_secs(1);

/// The kinds of clipboard content that are text, best first.
const TEXT: [&str; 4] = [
    "text/plain;charset=utf-8",
    "UTF8_STRING",
    "text/plain",
    "STRING",
];

/// Why there is no overlay.
#[derive(Debug)]
pub enum Unavailable {
    /// Not a Wayland session, or a compositor without the layer shell.
    /// Nothing is wrong: this is what the window is for.
    Absent,
    /// The compositor has what it takes and it did not work.
    Failed(String),
}

fn failed(what: &str, err: impl std::fmt::Display) -> Unavailable {
    Unavailable::Failed(format!("{what}: {err}"))
}

/// What the compositor tells the prompt, and what it is told.
struct State {
    registry: RegistryState,
    seats: SeatState,
    outputs: OutputState,
    shm: Shm,
    compositor: CompositorState,
    handle: LoopHandle<'static, State>,
    qh: QueueHandle<State>,

    layer: LayerSurface,
    /// With these two the surface can have any scale, not only whole ones.
    viewport: Option<WpViewport>,
    fractional: Option<WpFractionalScaleV1>,
    keyboard: Option<wl_keyboard::WlKeyboard>,
    pointer: Option<ThemedPointer>,
    touch: Option<wl_touch::WlTouch>,
    /// The finger that stands in for the pointer, and where it is.
    finger: Option<(i32, Pos2)>,
    /// Where the clipboard is asked for, on compositors that have one.
    clipboard: Option<DataDeviceManagerState>,
    device: Option<DataDevice>,
    /// What was pasted arrives here from the thread that read it.
    pasted: (Sender<String>, Receiver<String>),
    wake: Ping,

    /// The compositor has said how large the surface is to be.
    configured: bool,
    /// The compositor took the surface away, with its output for one.
    closed: bool,
    /// In the surface's own units, which are egui's points.
    size: (u32, u32),
    scale: f64,
    /// The size or the scale changed since the last frame.
    resized: bool,
    focused: bool,
    modifiers: egui::Modifiers,
    /// What happened since the last frame.
    events: Vec<Event>,
    cursor: CursorIcon,
    /// Something changed and the prompt has to be drawn again.
    dirty: bool,
    /// A frame was handed over and the compositor has not shown it yet.
    waiting: bool,
}

impl State {
    fn set_scale(&mut self, scale: f64) {
        if scale > 0.0 && (scale - self.scale).abs() > f64::EPSILON {
            self.scale = scale;
            self.resized = true;
            self.dirty = true;
        }
    }

    /// The size of the surface in pixels.
    fn pixels(&self) -> (u32, u32) {
        let pixels = |points: u32| ((f64::from(points) * self.scale).round() as u32).max(1);
        (pixels(self.size.0), pixels(self.size.1))
    }

    fn key_down(&mut self, event: &KeyEvent, repeat: bool) {
        // Keys only come to whoever has the keyboard. A compositor that
        // hands it over before it has sent a keymap is not heard saying
        // so, and the key is the news then.
        self.focus(true);
        let modifiers = self.modifiers;
        let key = keys::named(event.keysym).or_else(|| {
            modifiers
                .ctrl
                .then(|| keys::by_position(event.raw_code))
                .flatten()
        });
        let paste = matches!(key, Some(egui::Key::V) if modifiers.ctrl)
            || matches!(key, Some(egui::Key::Insert) if modifiers.shift);
        if paste {
            if !repeat {
                self.paste();
            }
            return;
        }
        if let Some(key) = key {
            self.events.push(Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat,
                modifiers,
            });
        }
        if let Some(text) = keys::typed(event.utf8.as_deref(), modifiers) {
            self.events.push(Event::Text(text));
        }
        self.dirty = true;
    }

    fn focus(&mut self, focused: bool) {
        if self.focused == focused {
            return;
        }
        self.focused = focused;
        if !focused {
            self.modifiers = egui::Modifiers::NONE;
            self.events.push(Event::ModifiersChanged(self.modifiers));
        }
        self.events.push(Event::WindowFocused(focused));
        self.dirty = true;
    }

    /// Asks whoever holds the clipboard for its text. The answer comes
    /// through a pipe, whenever that program gets to it, so a thread waits
    /// for it and the prompt goes on.
    fn paste(&mut self) {
        let Some(offer) = self
            .device
            .as_ref()
            .and_then(|device| device.data().selection_offer())
        else {
            return;
        };
        let kind = offer.with_mime_types(|offered| {
            TEXT.iter()
                .find(|kind| offered.iter().any(|offered| offered == *kind))
                .map(|kind| (*kind).to_owned())
        });
        let (Some(kind), Ok((reader, writer))) = (kind, std::io::pipe()) else {
            return;
        };
        receive_to_fd(offer.inner(), kind, writer.into());
        let (pasted, wake) = (self.pasted.0.clone(), self.wake.clone());
        if let Err(err) = thread::Builder::new()
            .name("clipboard".into())
            .spawn(move || {
                // The field takes no more than its limit, and what is read
                // here may well be a password.
                let mut bytes = Zeroizing::new(Vec::new());
                let most = field::LIMIT as u64 + 4;
                if reader.take(most).read_to_end(&mut bytes).is_err() {
                    return;
                }
                // Cut off in the middle of a character, the rest is still text.
                let text = match std::str::from_utf8(&bytes) {
                    Ok(text) => text,
                    Err(err) => {
                        std::str::from_utf8(&bytes[..err.valid_up_to()]).unwrap_or_default()
                    }
                };
                if pasted.send(text.to_owned()).is_ok() {
                    wake.ping();
                }
            })
        {
            eprintln!("vault-prompt: cannot start clipboard reader: {err}");
        }
    }

    /// A finger stands in for the pointer with its button held.
    fn finger_up(&mut self) {
        if let Some((_, pos)) = self.finger.take() {
            self.events.push(Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: self.modifiers,
            });
            self.events.push(Event::PointerGone);
            self.dirty = true;
        }
    }

    fn set_cursor(&mut self, conn: &Connection) {
        if let Some(pointer) = &self.pointer {
            // Without a cursor of its own the surface shows whatever the
            // last one under the pointer left, and that is all a failure
            // here costs.
            let _ = pointer.set_cursor(conn, self.cursor);
        }
    }
}

impl CompositorHandler for State {
    fn scale_factor_changed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        factor: i32,
    ) {
        // Where the compositor states a scale in fractions, that one counts.
        if self.fractional.is_none() {
            self.set_scale(f64::from(factor));
        }
    }

    fn transform_changed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _transform: wl_output::Transform,
    ) {
    }

    fn frame(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _time: u32,
    ) {
        self.waiting = false;
    }

    fn surface_enter(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _output: &wl_output::WlOutput,
    ) {
    }

    fn surface_leave(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _surface: &wl_surface::WlSurface,
        _output: &wl_output::WlOutput,
    ) {
    }
}

impl OutputHandler for State {
    fn output_state(&mut self) -> &mut OutputState {
        &mut self.outputs
    }

    fn new_output(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _output: wl_output::WlOutput,
    ) {
    }

    fn update_output(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _output: wl_output::WlOutput,
    ) {
    }

    fn output_destroyed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _output: wl_output::WlOutput,
    ) {
    }
}

impl LayerShellHandler for State {
    fn closed(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, _layer: &LayerSurface) {
        self.closed = true;
    }

    fn configure(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _layer: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _serial: u32,
    ) {
        // A zero leaves that side to the prompt, which has asked for the
        // size it wants. Any other size is the compositor's to decide.
        let (width, height) = configure.new_size;
        let size = (
            if width == 0 { self.size.0 } else { width },
            if height == 0 { self.size.1 } else { height },
        );
        if size != self.size || !self.configured {
            self.size = size;
            self.resized = true;
        }
        self.configured = true;
        self.dirty = true;
    }
}

impl SeatHandler for State {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seats
    }

    fn new_seat(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, _seat: wl_seat::WlSeat) {}

    fn new_capability(
        &mut self,
        _conn: &Connection,
        qh: &QueueHandle<Self>,
        seat: wl_seat::WlSeat,
        capability: Capability,
    ) {
        if capability == Capability::Keyboard && self.keyboard.is_none() {
            // A held key goes on typing, at the pace the compositor names.
            let again = Box::new(
                |state: &mut State, _: &wl_keyboard::WlKeyboard, event: KeyEvent| {
                    state.key_down(&event, true);
                },
            );
            self.keyboard = self
                .seats
                .get_keyboard_with_repeat(qh, &seat, None, self.handle.clone(), again)
                .ok();
        }
        if capability == Capability::Keyboard && self.device.is_none() {
            // The clipboard is offered to whoever has the keyboard.
            self.device = self
                .clipboard
                .as_ref()
                .map(|clipboard| clipboard.get_data_device(qh, &seat));
        }
        if capability == Capability::Touch && self.touch.is_none() {
            self.touch = self.seats.get_touch(qh, &seat).ok();
        }
        if capability == Capability::Pointer && self.pointer.is_none() {
            // For the pointer's picture, on compositors that leave
            // drawing it to the client.
            let surface = self.compositor.create_surface(qh);
            self.pointer = self
                .seats
                .get_pointer_with_theme(qh, &seat, self.shm.wl_shm(), surface, ThemeSpec::System)
                .ok();
        }
    }

    fn remove_capability(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _seat: wl_seat::WlSeat,
        capability: Capability,
    ) {
        if capability == Capability::Keyboard
            && let Some(keyboard) = self.keyboard.take()
        {
            keyboard.release();
            self.focus(false);
        }
        if capability == Capability::Pointer
            && let Some(pointer) = self.pointer.take()
        {
            pointer.pointer().release();
        }
        if capability == Capability::Touch
            && let Some(touch) = self.touch.take()
        {
            touch.release();
            self.finger_up();
        }
    }

    fn remove_seat(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, _seat: wl_seat::WlSeat) {
    }
}

impl KeyboardHandler for State {
    fn enter(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _keyboard: &wl_keyboard::WlKeyboard,
        _surface: &wl_surface::WlSurface,
        _serial: u32,
        _raw: &[u32],
        _keysyms: &[Keysym],
    ) {
        self.focus(true);
    }

    fn leave(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _keyboard: &wl_keyboard::WlKeyboard,
        _surface: &wl_surface::WlSurface,
        _serial: u32,
    ) {
        self.focus(false);
    }

    fn press_key(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _keyboard: &wl_keyboard::WlKeyboard,
        _serial: u32,
        event: KeyEvent,
    ) {
        self.key_down(&event, false);
    }

    fn release_key(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _keyboard: &wl_keyboard::WlKeyboard,
        _serial: u32,
        event: KeyEvent,
    ) {
        if let Some(key) = keys::named(event.keysym) {
            self.events.push(Event::Key {
                key,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: self.modifiers,
            });
            self.dirty = true;
        }
    }

    fn update_modifiers(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _keyboard: &wl_keyboard::WlKeyboard,
        _serial: u32,
        modifiers: Modifiers,
        _layout: u32,
    ) {
        self.modifiers = egui::Modifiers {
            alt: modifiers.alt,
            ctrl: modifiers.ctrl,
            shift: modifiers.shift,
            mac_cmd: false,
            command: modifiers.ctrl,
        };
        self.events.push(Event::ModifiersChanged(self.modifiers));
        self.dirty = true;
    }
}

impl PointerHandler for State {
    fn pointer_frame(
        &mut self,
        conn: &Connection,
        _qh: &QueueHandle<Self>,
        _pointer: &wl_pointer::WlPointer,
        events: &[PointerEvent],
    ) {
        for event in events {
            if &event.surface != self.layer.wl_surface() {
                continue;
            }
            let pos = pos2(event.position.0 as f32, event.position.1 as f32);
            match event.kind {
                PointerEventKind::Enter { .. } => {
                    self.set_cursor(conn);
                    self.events.push(Event::PointerMoved(pos));
                }
                PointerEventKind::Leave { .. } => self.events.push(Event::PointerGone),
                PointerEventKind::Motion { .. } => self.events.push(Event::PointerMoved(pos)),
                PointerEventKind::Press { button, .. }
                | PointerEventKind::Release { button, .. } => {
                    let button = match button {
                        BTN_LEFT => PointerButton::Primary,
                        BTN_RIGHT => PointerButton::Secondary,
                        BTN_MIDDLE => PointerButton::Middle,
                        _ => continue,
                    };
                    self.events.push(Event::PointerButton {
                        pos,
                        button,
                        pressed: matches!(event.kind, PointerEventKind::Press { .. }),
                        modifiers: self.modifiers,
                    });
                }
                // Nothing in the prompt scrolls.
                PointerEventKind::Axis { .. } => continue,
            }
            self.dirty = true;
        }
    }
}

impl TouchHandler for State {
    fn down(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _touch: &wl_touch::WlTouch,
        _serial: u32,
        _time: u32,
        surface: wl_surface::WlSurface,
        id: i32,
        position: (f64, f64),
    ) {
        if self.finger.is_some() || &surface != self.layer.wl_surface() {
            return;
        }
        let pos = pos2(position.0 as f32, position.1 as f32);
        self.finger = Some((id, pos));
        self.events.push(Event::PointerMoved(pos));
        self.events.push(Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: self.modifiers,
        });
        self.dirty = true;
    }

    fn up(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _touch: &wl_touch::WlTouch,
        _serial: u32,
        _time: u32,
        id: i32,
    ) {
        if self.finger.is_some_and(|(finger, _)| finger == id) {
            self.finger_up();
        }
    }

    fn motion(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _touch: &wl_touch::WlTouch,
        _time: u32,
        id: i32,
        position: (f64, f64),
    ) {
        if let Some((finger, pos)) = &mut self.finger
            && *finger == id
        {
            *pos = pos2(position.0 as f32, position.1 as f32);
            self.events.push(Event::PointerMoved(*pos));
            self.dirty = true;
        }
    }

    fn shape(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _touch: &wl_touch::WlTouch,
        _id: i32,
        _major: f64,
        _minor: f64,
    ) {
    }

    fn orientation(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _touch: &wl_touch::WlTouch,
        _id: i32,
        _orientation: f64,
    ) {
    }

    fn cancel(&mut self, _conn: &Connection, _qh: &QueueHandle<Self>, _touch: &wl_touch::WlTouch) {
        // The compositor took the touch for something of its own: nothing
        // was pressed.
        if self.finger.take().is_some() {
            self.events.push(Event::PointerGone);
            self.dirty = true;
        }
    }
}

// The prompt only ever reads the clipboard. Nothing is dragged onto it and
// it offers nothing, and the toolkit wants to be told so in full.
impl DataDeviceHandler for State {
    fn enter(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _device: &wl_data_device::WlDataDevice,
        _x: f64,
        _y: f64,
        _surface: &wl_surface::WlSurface,
    ) {
    }

    fn leave(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _device: &wl_data_device::WlDataDevice,
    ) {
    }

    fn motion(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _device: &wl_data_device::WlDataDevice,
        _x: f64,
        _y: f64,
    ) {
    }

    fn selection(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _device: &wl_data_device::WlDataDevice,
    ) {
    }

    fn drop_performed(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _device: &wl_data_device::WlDataDevice,
    ) {
    }
}

impl DataOfferHandler for State {
    fn source_actions(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _offer: &mut DragOffer,
        _actions: DndAction,
    ) {
    }

    fn selected_action(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _offer: &mut DragOffer,
        _action: DndAction,
    ) {
    }
}

impl DataSourceHandler for State {
    fn accept_mime(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
        _mime: Option<String>,
    ) {
    }

    fn send_request(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
        _mime: String,
        _fd: WritePipe,
    ) {
    }

    fn cancelled(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
    ) {
    }

    fn dnd_dropped(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
    ) {
    }

    fn dnd_finished(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
    ) {
    }

    fn action(
        &mut self,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
        _source: &wl_data_source::WlDataSource,
        _action: DndAction,
    ) {
    }
}

impl ShmHandler for State {
    fn shm_state(&mut self) -> &mut Shm {
        &mut self.shm
    }
}

impl ProvidesRegistryState for State {
    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry
    }
    registry_handlers![OutputState, SeatState];
}

impl Dispatch<WpFractionalScaleV1, ()> for State {
    fn event(
        state: &mut Self,
        _: &WpFractionalScaleV1,
        event: wp_fractional_scale_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wp_fractional_scale_v1::Event::PreferredScale { scale } = event {
            // The protocol counts in 120ths.
            state.set_scale(f64::from(scale) / 120.0);
        }
    }
}

delegate_compositor!(State);
delegate_output!(State);
delegate_layer!(State);
delegate_seat!(State);
delegate_keyboard!(State);
delegate_pointer!(State);
delegate_touch!(State);
delegate_data_device!(State);
delegate_shm!(State);
delegate_registry!(State);
delegate_noop!(State: WpFractionalScaleManagerV1);
delegate_noop!(State: WpViewporter);
delegate_noop!(State: WpViewport);

/// The prompt's side of the desktop's accessibility bus.
///
/// A screen reader asks for the prompt's tree from a thread of the
/// adapter's, and what it asks is passed on to the thread that draws.
struct Reader {
    adapter: Adapter,
    /// A screen reader has asked for the tree.
    wanted: Arc<AtomicBool>,
    /// What a screen reader asked a control to do.
    asked: Receiver<ActionRequest>,
}

struct Wanted(Arc<AtomicBool>, Ping);

impl ActivationHandler for Wanted {
    fn request_initial_tree(&mut self) -> Option<TreeUpdate> {
        // The tree comes with the next frame.
        self.0.store(true, Ordering::Relaxed);
        self.1.ping();
        None
    }
}

struct Asked(Sender<ActionRequest>, Ping);

impl ActionHandler for Asked {
    fn do_action(&mut self, request: ActionRequest) {
        if self.0.send(request).is_ok() {
            self.1.ping();
        }
    }
}

struct Gone;

impl DeactivationHandler for Gone {
    fn deactivate_accessibility(&mut self) {}
}

impl Reader {
    fn new(wake: &Ping) -> Reader {
        let wanted = Arc::new(AtomicBool::new(false));
        let (requests, asked) = mpsc::channel();
        Reader {
            adapter: Adapter::new(
                Wanted(Arc::clone(&wanted), wake.clone()),
                Asked(requests, wake.clone()),
                Gone,
            ),
            wanted,
            asked,
        }
    }
}

/// What draws on the surface.
struct Gl {
    painter: Painter,
    surface: Surface<WindowSurface>,
    context: PossiblyCurrentContext,
}

impl Gl {
    fn new(
        conn: &Connection,
        surface: &wl_surface::WlSurface,
        pixels: (u32, u32),
    ) -> Result<Gl, String> {
        let display = NonNull::new(conn.backend().display_ptr().cast::<c_void>())
            .ok_or("the connection has no display")?;
        let window = NonNull::new(surface.id().as_ptr().cast::<c_void>())
            .ok_or("the surface no longer exists")?;
        let display = RawDisplayHandle::Wayland(WaylandDisplayHandle::new(display));
        let window = RawWindowHandle::Wayland(WaylandWindowHandle::new(window));
        let err = |what: &str| {
            let what = what.to_owned();
            move |err: glutin::error::Error| format!("{what}: {err}")
        };

        // SAFETY: the display belongs to `conn`, which the caller keeps for
        // as long as it keeps what is returned here.
        let display = unsafe { Display::new(display, DisplayApiPreference::Egl) }
            .map_err(err("cannot get an EGL display"))?;
        let template = ConfigTemplateBuilder::new()
            .with_alpha_size(8)
            .with_depth_size(0)
            .with_stencil_size(0)
            .with_transparency(true)
            .compatible_with_native_window(window)
            .build();
        // SAFETY: the window handle in the template is a live surface.
        let config = unsafe { display.find_configs(template) }
            .map_err(err("cannot list EGL configurations"))?
            // The prompt is flat shapes and text: nothing gains from
            // multisampling.
            .min_by_key(|config| config.num_samples())
            .ok_or("no EGL configuration with transparency")?;

        // Whatever OpenGL the driver has by default, and OpenGL ES where it
        // has none.
        let attempts = [
            ContextAttributesBuilder::new().build(Some(window)),
            ContextAttributesBuilder::new()
                .with_context_api(ContextApi::Gles(None))
                .build(Some(window)),
        ];
        let mut context = Err("no context".to_owned());
        for attributes in &attempts {
            // SAFETY: the window handle in the attributes is a live surface.
            context = unsafe { display.create_context(&config, attributes) }
                .map_err(err("cannot create an OpenGL context"));
            if context.is_ok() {
                break;
            }
        }
        let context = context?;

        let width = NonZeroU32::new(pixels.0).ok_or("the surface has no width")?;
        let height = NonZeroU32::new(pixels.1).ok_or("the surface has no height")?;
        let attributes =
            SurfaceAttributesBuilder::<WindowSurface>::new().build(window, width, height);
        // SAFETY: the window handle is a live surface, which the caller
        // keeps for as long as it keeps what is returned here.
        let surface = unsafe { display.create_window_surface(&config, &attributes) }
            .map_err(err("cannot create an EGL surface"))?;
        let context = context
            .make_current(&surface)
            .map_err(err("cannot use the OpenGL context"))?;
        // The prompt paces itself by the compositor's frame callbacks. Left
        // to wait in the swap, it would hang for as long as the compositor
        // shows nothing of it.
        let _ = surface.set_swap_interval(&context, SwapInterval::DontWait);

        // SAFETY: the context is current on this thread, and the loader
        // hands out its functions.
        let gl = unsafe {
            glow::Context::from_loader_function_cstr(|name| display.get_proc_address(name))
        };
        let painter = Painter::new(Arc::new(gl), "", None, true)
            .map_err(|err| format!("cannot set up drawing: {err}"))?;
        Ok(Gl {
            painter,
            surface,
            context,
        })
    }
}

impl Drop for Gl {
    fn drop(&mut self) {
        self.painter.destroy();
    }
}

/// The overlay, set up and not shown yet.
pub struct Overlay {
    // In the order they have to go: what draws before the surface it draws
    // on, the surface before the connection.
    gl: Gl,
    ctx: egui::Context,
    reader: Reader,
    state: State,
    event_loop: EventLoop<'static, State>,
    conn: Connection,
    wake: Ping,
    started: Instant,
    drawn: Instant,
    /// Whether the screen reader was last told the prompt has the keyboard.
    announced: Option<bool>,
    /// The first frame is laid out twice: wrapped, centred text settles on
    /// the second pass.
    first: bool,
}

/// Sets the overlay up, as far as it goes without showing anything.
pub fn open(size: egui::Vec2) -> Result<Overlay, Unavailable> {
    let conn = Connection::connect_to_env().map_err(|_| Unavailable::Absent)?;
    let (globals, mut queue) = registry_queue_init::<State>(&conn)
        .map_err(|err| failed("cannot list the compositor's globals", err))?;
    let qh = queue.handle();
    let shell = LayerShell::bind(&globals, &qh).map_err(|_| Unavailable::Absent)?;
    let compositor = CompositorState::bind(&globals, &qh)
        .map_err(|err| failed("cannot bind wl_compositor", err))?;
    let shm = Shm::bind(&globals, &qh).map_err(|err| failed("cannot bind wl_shm", err))?;
    let event_loop: EventLoop<'static, State> =
        EventLoop::try_new().map_err(|err| failed("cannot set up the event loop", err))?;
    let (wake, woken) = make_ping().map_err(|err| failed("cannot set up the event loop", err))?;

    let size = (size.x.round() as u32, size.y.ceil() as u32);
    let surface = compositor.create_surface(&qh);
    // Scales that are not whole numbers take both of these.
    let viewporter = globals.bind::<WpViewporter, _, _>(&qh, 1..=1, ()).ok();
    let scales = globals
        .bind::<WpFractionalScaleManagerV1, _, _>(&qh, 1..=1, ())
        .ok();
    let (viewport, fractional) = match (viewporter, scales) {
        (Some(viewporter), Some(scales)) => (
            Some(viewporter.get_viewport(&surface, &qh, ())),
            Some(scales.get_fractional_scale(&surface, &qh, ())),
        ),
        _ => (None, None),
    };
    // Above everything, full-screen windows included, and on the output
    // the compositor picks, which is the one in use.
    let layer =
        shell.create_layer_surface(&qh, surface, Layer::Overlay, Some("vault-prompt"), None);
    layer.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
    // No anchors: the compositor centres the surface.
    layer.set_size(size.0, size.1);
    // The first commit has no content. The compositor answers with the
    // size, and only content after that puts the surface on screen.
    layer.commit();

    let mut state = State {
        registry: RegistryState::new(&globals),
        seats: SeatState::new(&globals, &qh),
        outputs: OutputState::new(&globals, &qh),
        shm,
        compositor,
        handle: event_loop.handle(),
        qh: qh.clone(),
        layer,
        viewport,
        fractional,
        keyboard: None,
        pointer: None,
        touch: None,
        finger: None,
        clipboard: DataDeviceManagerState::bind(&globals, &qh).ok(),
        device: None,
        pasted: mpsc::channel(),
        wake: wake.clone(),
        configured: false,
        closed: false,
        size,
        scale: 1.0,
        resized: true,
        focused: false,
        modifiers: egui::Modifiers::NONE,
        events: Vec::new(),
        cursor: CursorIcon::Default,
        dirty: true,
        waiting: false,
    };
    let deadline = Instant::now() + SETUP;
    while !state.configured {
        queue
            .roundtrip(&mut state)
            .map_err(|err| failed("lost the connection to the compositor", err))?;
        if state.closed {
            return Err(Unavailable::Failed(
                "the compositor closed the surface".into(),
            ));
        }
        if Instant::now() >= deadline {
            return Err(Unavailable::Failed(
                "the compositor did not respond in time".into(),
            ));
        }
    }

    // An overlay cannot be moved. On an output it does not fit on, its
    // buttons would be out of reach, and a window is the better of two bad
    // choices there.
    let (_, tall) = state.size;
    let short = state.outputs.outputs().any(|output| {
        let height = state
            .outputs
            .info(&output)
            .and_then(|info| info.logical_size);
        height.is_some_and(|(_, height)| height > 0 && height.unsigned_abs() < tall)
    });
    if short {
        return Err(Unavailable::Failed(
            "an output is too small for the prompt".into(),
        ));
    }

    let gl =
        Gl::new(&conn, state.layer.wl_surface(), state.pixels()).map_err(Unavailable::Failed)?;

    event_loop
        .handle()
        .insert_source(woken, |_, _, state: &mut State| state.dirty = true)
        .map_err(|err| failed("cannot set up the event loop", err))?;
    WaylandSource::new(conn.clone(), queue)
        .insert(event_loop.handle())
        .map_err(|err| failed("cannot set up the event loop", err))?;

    Ok(Overlay {
        gl,
        ctx: egui::Context::default(),
        reader: Reader::new(&wake),
        state,
        event_loop,
        conn,
        wake,
        started: Instant::now(),
        drawn: Instant::now(),
        announced: None,
        first: true,
    })
}

impl Overlay {
    /// The context the prompt is drawn in: fonts and pictures go here.
    pub fn ctx(&self) -> &egui::Context {
        &self.ctx
    }

    /// Something to call from another thread when there is news to show.
    pub fn waker(&self) -> impl Fn() + Send + 'static {
        let wake = self.wake.clone();
        move || wake.ping()
    }

    /// Shows the prompt until it has ended.
    pub fn run(mut self, dialog: &mut dyn Prompt) -> Result<(), String> {
        let mut again: Option<Instant> = None;
        while !dialog.ended() {
            let now = Instant::now();
            let mut wait = again.map(|at| at.saturating_duration_since(now));
            if self.state.dirty {
                let stalled = if self.state.waiting {
                    STALLED.saturating_sub(self.drawn.elapsed())
                } else {
                    Duration::ZERO
                };
                wait = Some(wait.map_or(stalled, |wait| wait.min(stalled)));
            }
            self.event_loop
                .dispatch(wait, &mut self.state)
                .map_err(|err| format!("lost the connection to the compositor: {err}"))?;
            if self.state.closed {
                dialog.cancel();
                break;
            }
            dialog.poll();
            if again.is_some_and(|at| Instant::now() >= at) {
                again = None;
                self.state.dirty = true;
            }
            if self.state.dirty && (!self.state.waiting || self.drawn.elapsed() >= STALLED) {
                again = self.draw(dialog)?;
            }
        }
        // Dropping the surface is what gives the keyboard back; the
        // compositor has to hear of it before the process is done.
        drop(self.gl);
        drop(self.state);
        let _ = self.conn.flush();
        Ok(())
    }

    fn input(&mut self) -> egui::RawInput {
        let state = &mut self.state;
        state
            .events
            .extend(state.pasted.1.try_iter().map(Event::Paste));
        let asked = self.reader.asked.try_iter();
        state
            .events
            .extend(asked.map(Event::AccessKitActionRequest));
        let (width, height) = state.size;
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                Pos2::ZERO,
                vec2(width as f32, height as f32),
            )),
            time: Some(self.started.elapsed().as_secs_f64()),
            events: std::mem::take(&mut state.events),
            focused: state.focused,
            ..Default::default()
        };
        let viewport = input.viewports.entry(ViewportId::ROOT).or_default();
        viewport.native_pixels_per_point = Some(state.scale as f32);
        viewport.focused = Some(state.focused);
        input
    }

    /// Draws one frame and says when the next is due, if the prompt asks
    /// for one by itself.
    fn draw(&mut self, dialog: &mut dyn Prompt) -> Result<Option<Instant>, String> {
        let pixels = self.state.pixels();
        if self.state.resized {
            self.state.resized = false;
            let surface = self.state.layer.wl_surface();
            match &self.state.viewport {
                // The buffer has the output's pixels and the viewport
                // says how large that is in the surface's units.
                Some(viewport) => {
                    let (width, height) = self.state.size;
                    viewport.set_destination(width as i32, height as i32);
                }
                None => surface.set_buffer_scale(self.state.scale.round() as i32),
            }
            if let (Some(width), Some(height)) =
                (NonZeroU32::new(pixels.0), NonZeroU32::new(pixels.1))
            {
                self.gl.surface.resize(&self.gl.context, width, height);
            }
        }

        if self.reader.wanted.swap(false, Ordering::Relaxed) {
            self.ctx.enable_accesskit();
        }
        let focused = self.state.focused;
        let input = self.input();
        let mut output = if std::mem::take(&mut self.first) {
            // The pass that only settles the layout hears of nothing that
            // happened, or it would happen twice.
            let mut settle = input.clone();
            settle.events.clear();
            let mut output = self.ctx.run_ui(settle, |ui| dialog.show(ui));
            output.append(self.ctx.run_ui(input, |ui| dialog.show(ui)));
            output
        } else {
            self.ctx.run_ui(input, |ui| dialog.show(ui))
        };
        self.state.dirty = false;

        if let Some(tree) = output.platform_output.accesskit_update.take() {
            self.reader.adapter.update_if_active(|| tree);
        }
        if self.announced != Some(focused) {
            self.announced = Some(focused);
            self.reader.adapter.update_window_focus_state(focused);
        }

        let cursor = match output.platform_output.cursor_icon {
            egui::CursorIcon::PointingHand => CursorIcon::Pointer,
            egui::CursorIcon::Text => CursorIcon::Text,
            _ => CursorIcon::Default,
        };
        if cursor != self.state.cursor {
            self.state.cursor = cursor;
            self.state.set_cursor(&self.conn);
        }

        let primitives = self
            .ctx
            .tessellate(std::mem::take(&mut output.shapes), output.pixels_per_point);
        let size = [pixels.0, pixels.1];
        self.gl.painter.clear(size, [0.0; 4]);
        self.gl.painter.paint_and_update_textures(
            size,
            output.pixels_per_point,
            &primitives,
            &mut output.textures_delta,
        );
        // Asked for before the frame is handed over, so that it is this
        // frame the compositor answers for.
        let surface = self.state.layer.wl_surface();
        surface.frame(&self.state.qh, surface.clone());
        self.gl
            .surface
            .swap_buffers(&self.gl.context)
            .map_err(|err| format!("cannot show a frame: {err}"))?;
        self.state.waiting = true;
        self.drawn = Instant::now();

        let delay = output
            .viewport_output
            .get(&ViewportId::ROOT)
            .map_or(Duration::MAX, |viewport| viewport.repaint_delay);
        Ok(Instant::now().checked_add(delay))
    }
}
