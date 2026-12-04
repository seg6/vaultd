//! What a key on a Wayland keyboard is to the prompt.
//!
//! The compositor sends key codes and a keymap; the keymap turns a code
//! into a symbol and into text. The symbol decides what a key does (Tab,
//! Enter, Escape), the text is what is typed into the password.

use eframe::egui::{Key, Modifiers};
use smithay_client_toolkit::seat::keyboard::Keysym;

const LETTERS: [Key; 26] = [
    Key::A,
    Key::B,
    Key::C,
    Key::D,
    Key::E,
    Key::F,
    Key::G,
    Key::H,
    Key::I,
    Key::J,
    Key::K,
    Key::L,
    Key::M,
    Key::N,
    Key::O,
    Key::P,
    Key::Q,
    Key::R,
    Key::S,
    Key::T,
    Key::U,
    Key::V,
    Key::W,
    Key::X,
    Key::Y,
    Key::Z,
];

/// The key a symbol stands for, of the keys the prompt does something on.
pub fn named(keysym: Keysym) -> Option<Key> {
    let key = match keysym {
        Keysym::Escape => Key::Escape,
        // What Shift makes of Tab on most keymaps.
        Keysym::Tab | Keysym::KP_Tab | Keysym::ISO_Left_Tab => Key::Tab,
        Keysym::Return | Keysym::KP_Enter | Keysym::ISO_Enter => Key::Enter,
        Keysym::space | Keysym::KP_Space => Key::Space,
        Keysym::BackSpace => Key::Backspace,
        Keysym::Delete | Keysym::KP_Delete => Key::Delete,
        Keysym::Insert | Keysym::KP_Insert => Key::Insert,
        Keysym::Left | Keysym::KP_Left => Key::ArrowLeft,
        Keysym::Right | Keysym::KP_Right => Key::ArrowRight,
        Keysym::Up | Keysym::KP_Up => Key::ArrowUp,
        Keysym::Down | Keysym::KP_Down => Key::ArrowDown,
        Keysym::Home | Keysym::KP_Home => Key::Home,
        Keysym::End | Keysym::KP_End => Key::End,
        _ => {
            let letter = match keysym.raw() {
                raw @ 0x61..=0x7a => raw - 0x61,
                raw @ 0x41..=0x5a => raw - 0x41,
                _ => return None,
            };
            LETTERS[letter as usize]
        }
    };
    Some(key)
}

/// The letter a key has on a QWERTY keyboard, by the key's code.
///
/// Shortcuts go by this where the layout in use has no Latin letter on the
/// key: Ctrl+V pastes on a Greek or Russian layout too.
pub fn by_position(code: u32) -> Option<Key> {
    const ROWS: [(u32, &[u8]); 3] = [(16, b"qwertyuiop"), (30, b"asdfghjkl"), (44, b"zxcvbnm")];
    ROWS.iter().find_map(|(first, letters)| {
        let at = usize::try_from(code.checked_sub(*first)?).ok()?;
        let letter = letters.get(at)?;
        Some(LETTERS[usize::from(letter - b'a')])
    })
}

/// What a key press types, if anything. Keys that do something instead
/// (Enter, Backspace, anything with Ctrl) come with control characters or
/// with text that is not meant as text.
pub fn typed(utf8: Option<&str>, modifiers: Modifiers) -> Option<String> {
    let text = utf8?;
    if modifiers.ctrl || modifiers.command {
        return None;
    }
    let printable = |c: char| !c.is_control() && !('\u{e000}'..='\u{f8ff}').contains(&c);
    (!text.is_empty() && text.chars().all(printable)).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_that_do_something_are_named() {
        assert_eq!(named(Keysym::Escape), Some(Key::Escape));
        assert_eq!(named(Keysym::Return), Some(Key::Enter));
        assert_eq!(named(Keysym::KP_Enter), Some(Key::Enter));
        assert_eq!(named(Keysym::Tab), Some(Key::Tab));
        assert_eq!(named(Keysym::ISO_Left_Tab), Some(Key::Tab));
        assert_eq!(named(Keysym::space), Some(Key::Space));
        assert_eq!(named(Keysym::BackSpace), Some(Key::Backspace));
    }

    #[test]
    fn letters_are_named_in_either_case() {
        assert_eq!(named(Keysym::u), Some(Key::U));
        assert_eq!(named(Keysym::U), Some(Key::U));
        assert_eq!(named(Keysym::a), Some(Key::A));
        assert_eq!(named(Keysym::Z), Some(Key::Z));
    }

    #[test]
    fn other_symbols_are_no_key_of_the_prompt() {
        assert_eq!(named(Keysym::Cyrillic_ghe), None);
        assert_eq!(named(Keysym::eacute), None);
        assert_eq!(named(Keysym::_1), None);
        assert_eq!(named(Keysym::dead_acute), None);
        assert_eq!(named(Keysym::Shift_L), None);
    }

    #[test]
    fn a_key_has_its_qwerty_letter_by_position() {
        // KEY_Q, KEY_U, KEY_P, KEY_A, KEY_L, KEY_Z, KEY_V, KEY_M.
        for (code, key) in [
            (16, Key::Q),
            (22, Key::U),
            (25, Key::P),
            (30, Key::A),
            (38, Key::L),
            (44, Key::Z),
            (47, Key::V),
            (50, Key::M),
        ] {
            assert_eq!(by_position(code), Some(key), "code {code}");
        }
        // Escape, 1, Tab, Enter, the keys after each row, space.
        for code in [0, 1, 2, 15, 26, 28, 39, 51, 57, 1000] {
            assert_eq!(by_position(code), None, "code {code}");
        }
    }

    #[test]
    fn text_is_typed_and_control_characters_are_not() {
        let none = Modifiers::NONE;
        assert_eq!(typed(Some("a"), none), Some("a".to_owned()));
        assert_eq!(typed(Some("\u{e9}"), none), Some("\u{e9}".to_owned()));
        assert_eq!(typed(Some(" "), none), Some(" ".to_owned()));
        assert_eq!(typed(Some("A"), Modifiers::SHIFT), Some("A".to_owned()));
        assert_eq!(
            typed(Some("\u{3b1}"), Modifiers::ALT),
            Some("\u{3b1}".to_owned())
        );
        assert_eq!(typed(None, none), None);
        assert_eq!(typed(Some(""), none), None);
        // Enter, Backspace, Escape, Tab and Delete.
        for control in ["\r", "\u{8}", "\u{1b}", "\t", "\u{7f}"] {
            assert_eq!(typed(Some(control), none), None);
        }
    }

    #[test]
    fn nothing_is_typed_with_ctrl_held() {
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        };
        assert_eq!(typed(Some("u"), ctrl), None);
        assert_eq!(typed(Some("\u{15}"), ctrl), None);
    }
}
