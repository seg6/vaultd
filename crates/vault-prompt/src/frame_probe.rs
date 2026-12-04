//! Whether windows get their title bars from the compositor.

use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry;
use wayland_client::{Connection, Dispatch, QueueHandle};

/// The protocol a Wayland compositor offers when it can draw title bars.
const DECORATION_MANAGER: &str = "zxdg_decoration_manager_v1";

struct Probe;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Probe {
    fn event(
        _: &mut Probe,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Probe>,
    ) {
    }
}

/// True under X11, where the window manager draws them, and on Wayland
/// compositors that offer to (sway, Hyprland, niri, KWin). False where a
/// window is left to draw its own, which is GNOME's compositor and Weston.
/// Anything that cannot be found out counts as true: a title bar too many
/// is better than a window that looks cut off.
pub fn compositor_draws_title_bars() -> bool {
    // A socket handed over in WAYLAND_SOCKET can be taken once, and the
    // window needs it.
    if std::env::var_os("WAYLAND_DISPLAY").is_none() || std::env::var_os("WAYLAND_SOCKET").is_some()
    {
        return true;
    }
    let Ok(connection) = Connection::connect_to_env() else {
        return true;
    };
    let Ok((globals, _queue)) = registry_queue_init::<Probe>(&connection) else {
        return true;
    };
    globals.contents().with_list(|list| {
        list.iter()
            .any(|global| global.interface == DECORATION_MANAGER)
    })
}
