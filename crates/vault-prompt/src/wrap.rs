//! Balanced wrapping, as CSS `text-wrap: balance` does it: a text takes as
//! many lines as it needs at the full width, and those lines are made as
//! alike in length as they can be. No paragraph ends in one word alone.

/// Breaks `text` at spaces into lines no wider than `room`, as few as at
/// the full width and as even as can be. `width` measures a line. A word
/// wider than `room` gets a line of its own.
pub fn balance(text: &str, room: f32, width: impl Fn(&str) -> f32) -> Vec<String> {
    let words: Vec<&str> = text.split(' ').filter(|word| !word.is_empty()).collect();
    let full = greedy(&words, room, &width);
    if full.len() < 2 {
        return full;
    }
    // The narrowest width that still needs no more lines than the full one.
    // Wrapping greedily at it evens the lines out.
    let mut fits = room;
    let mut short = room / full.len() as f32;
    if greedy(&words, short, &width).len() <= full.len() {
        return greedy(&words, short, &width);
    }
    while fits - short > 0.5 {
        let mid = (fits + short) / 2.0;
        if greedy(&words, mid, &width).len() <= full.len() {
            fits = mid;
        } else {
            short = mid;
        }
    }
    greedy(&words, fits, &width)
}

/// Fills each line with as many words as fit in `room`.
fn greedy(words: &[&str], room: f32, width: &impl Fn(&str) -> f32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in words {
        if current.is_empty() {
            current.push_str(word);
            continue;
        }
        let longer = format!("{current} {word}");
        if width(&longer) <= room {
            current = longer;
        } else {
            lines.push(std::mem::replace(&mut current, (*word).to_owned()));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One unit a character, as a monospace font would measure.
    fn chars(text: &str) -> f32 {
        text.chars().count() as f32
    }

    #[test]
    fn a_text_that_fits_stays_on_one_line() {
        assert_eq!(balance("Wrong password.", 40.0, chars), ["Wrong password."]);
        assert_eq!(balance("", 40.0, chars), Vec::<String>::new());
    }

    #[test]
    fn no_word_is_left_alone_on_the_last_line() {
        // Greedy at 45 gives "The store is locked. The store password also" and
        // "unlocks it.".
        let text = "The store is locked. The store password also unlocks it.";
        let lines = balance(text, 45.0, chars);
        assert_eq!(
            lines,
            [
                "The store is locked. The store",
                "password also unlocks it."
            ]
        );
        let lines = balance("one two three four five six seven eight nine", 40.0, chars);
        assert_eq!(lines, ["one two three four five", "six seven eight nine"]);
    }

    #[test]
    fn lines_are_kept_as_few_as_at_the_full_width_and_evened_out() {
        let text = "aaa bbb ccc ddd eee fff ggg hhh iii jjj kkk";
        let full = greedy(&text.split(' ').collect::<Vec<_>>(), 20.0, &chars);
        assert_eq!(full.len(), 3);
        // Greedy leaves the last word alone.
        assert_eq!(full.last().unwrap(), "kkk");
        let lines = balance(text, 20.0, chars);
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|line| chars(line) <= 20.0));
        let widths: Vec<f32> = lines.iter().map(|line| chars(line)).collect();
        let spread = widths.iter().cloned().fold(0.0, f32::max)
            - widths.iter().cloned().fold(f32::MAX, f32::min);
        assert!(spread <= 4.0, "{lines:?}");
        assert_eq!(lines.join(" "), text);
    }

    #[test]
    fn a_word_too_long_for_the_room_has_a_line_of_its_own() {
        let lines = balance("a verylongwordindeed b", 10.0, chars);
        assert_eq!(lines, ["a", "verylongwordindeed", "b"]);
    }
}
