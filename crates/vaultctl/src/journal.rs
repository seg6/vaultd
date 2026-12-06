//! The journal's copy of the audit log, as a witness to its end.
//!
//! The chain shows a record that was changed, removed from the middle or
//! put out of order, but not one cut from the end: what is left is still a
//! chain. The core sends every record to the journal with the number the
//! chain gave it, and the journal is not the user's to rewrite. A number
//! there beyond the last in the store is a record that went.

use std::process::Command;

/// What the journal knows of a store's records.
#[derive(Debug, PartialEq, Eq)]
pub enum Witness {
    /// The newest record number it holds for the store.
    Saw(u64),
    /// It holds none that this user can read.
    Nothing,
    /// It could not be asked.
    Unavailable(String),
}

/// Asks journalctl for the numbers of the store's records.
pub fn newest(store: &str) -> Witness {
    let output = Command::new("journalctl")
        .args([
            "--quiet",
            "--no-pager",
            "--output=cat",
            "--output-fields=VAULTD_SEQ",
        ])
        .arg(format!("VAULTD_STORE={store}"))
        .output();
    match output {
        Err(e) => Witness::Unavailable(format!("journalctl: {e}")),
        Ok(out) if !out.status.success() => Witness::Unavailable(format!(
            "journalctl: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Ok(out) => highest(&String::from_utf8_lossy(&out.stdout)),
    }
}

/// The highest number among journalctl's lines, one value to a line.
fn highest(lines: &str) -> Witness {
    lines
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .max()
        .map_or(Witness::Nothing, Witness::Saw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_number_is_the_highest_not_the_last_line() {
        assert_eq!(highest("3\n4\n12\n5\n"), Witness::Saw(12));
        // Lines without the field, from a journal that kept only part of one.
        assert_eq!(highest("\n7\n\nnot a number\n"), Witness::Saw(7));
        assert_eq!(highest(""), Witness::Nothing);
    }
}
