//! The prompt on a real compositor: a headless sway started for each test.
//!
//! What is tested here cannot be tested without one. Whether the prompt
//! keeps the keyboard is the compositor's doing, and the prompt's part is
//! to ask for it in the way the compositor honours.

mod rig;

use std::thread::sleep;
use std::time::Duration;

use rig::{Sway, on_path, skip, wait_for};

#[test]
fn a_window_opened_later_does_not_get_what_is_typed() {
    let Some(sway) = Sway::start("later") else {
        return;
    };
    let prompt = sway.overlay(&["--demo", "access:sandboxed", "Wifi at the office"]);
    // Any window will do for the one that opens at the wrong moment. This
    // one says what was typed into it.
    let mut later = sway.window(&["--demo", "unlock"]);

    sway.type_text("demo");
    sway.press("Return");

    assert!(prompt.outcome().contains("demo: accepted"));
    assert!(later.running(), "the later window got an answer too");
    wait_for("the overlay to go", || sway.overlays().is_empty());
}

/// What the overlay is for: the same steps with the prompt as a window end
/// the other way round. Should a compositor ever stop handing the keyboard
/// to a new window, this fails and says the overlay has less to do.
#[test]
fn as_a_window_the_prompt_loses_the_keyboard_to_a_later_one() {
    let Some(sway) = Sway::start("window") else {
        return;
    };
    let mut prompt = sway.window(&["--demo", "access:sandboxed", "Wifi at the office"]);
    assert!(sway.overlays().is_empty(), "--window made an overlay");
    let later = sway.window(&["--demo", "unlock"]);

    sway.type_text("demo");
    sway.press("Return");

    assert!(later.outcome().contains("demo: accepted"));
    assert!(prompt.running(), "the prompt was answered after all");
}

#[test]
fn the_keyboard_works_the_overlay_and_escape_gives_it_back() {
    let Some(sway) = Sway::start("keys") else {
        return;
    };
    // A wrong password, cleared with Ctrl+U, then the right one in a
    // layout with more than ASCII in it.
    let prompt = sway.overlay(&["--demo", "unlock"]);
    sway.type_text("h\u{e9}llo w\u{f6}rld");
    sway.press("Return");
    // The field takes nothing while the core makes up its mind.
    sleep(Duration::from_millis(800));
    sway.type_text("left over");
    sway.wtype(&["-M", "ctrl", "u", "-m", "ctrl"]);
    sway.type_text("demo");
    sway.press("Return");
    let said = prompt.outcome();
    // Thirteen bytes: two of the eleven characters take two.
    assert!(said.contains("wrong password (13 bytes)"), "{said}");
    assert!(said.contains("demo: accepted"), "{said}");

    // Tab goes from the field to the first button, which is the one that
    // says no, and space presses it.
    let prompt = sway.overlay(&["--demo", "unlock"]);
    sway.press("Tab");
    sway.press("space");
    let said = prompt.outcome();
    assert!(said.contains("demo: cancelled"), "{said}");

    let prompt = sway.overlay(&["--demo", "unlock"]);
    sway.press("Escape");
    let said = prompt.outcome();
    assert!(said.contains("demo: cancelled"), "{said}");
    wait_for("the overlay to go", || sway.overlays().is_empty());

    // With the overlay gone, the keyboard is the next window's again.
    let window = sway.window(&["--demo", "unlock"]);
    wait_for("the window to have the focus", || sway.windows().1);
    sway.type_text("demo");
    sway.press("Return");
    assert!(window.outcome().contains("demo: accepted"));
}

#[test]
fn the_pointer_works_the_overlay() {
    let Some(sway) = Sway::start("pointer") else {
        return;
    };
    let prompt = sway.overlay(&["--demo", "unlock"]);
    let [left, top, _, height] = sway.overlays()[0];
    // The button that says no is the left one of the two at the bottom.
    sway.click(left + 115, top + height - 46);
    assert!(prompt.outcome().contains("demo: cancelled"));
}

#[test]
fn the_clipboard_is_pasted_into_the_overlay() {
    if !on_path("wl-copy") {
        skip("not run: no wl-copy on this machine");
        return;
    }
    let Some(sway) = Sway::start("paste") else {
        return;
    };
    let mut clipboard = sway
        .command("wl-copy")
        .args(["--foreground", "demo"])
        .spawn()
        .expect("fill the clipboard");
    sleep(Duration::from_millis(300));

    let prompt = sway.overlay(&["--demo", "unlock"]);
    sway.wtype(&["-M", "ctrl", "v", "-m", "ctrl"]);
    sleep(Duration::from_millis(300));
    sway.press("Return");
    let said = prompt.outcome();
    let _ = clipboard.kill();
    let _ = clipboard.wait();
    assert!(said.contains("demo: accepted"), "{said}");
}
