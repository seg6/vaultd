//! Findings and terminal formatting. Checks never depend on rendered messages.

use crate::output::{self, Paint, count};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Level {
    Ok,
    Note,
    Problem,
}

/// A command that fixes a finding, and who runs it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Fix {
    Run(String),
    AsRoot(String),
}

pub(super) struct Finding {
    /// The heading it is printed under.
    section: &'static str,
    pub(super) level: Level,
    /// One line that says what was found.
    pub(super) text: String,
    /// What it means and what to do, in sentences.
    detail: String,
    pub(super) fix: Option<Fix>,
}

#[derive(Default)]
pub(super) struct Report {
    section: &'static str,
    pub(super) findings: Vec<Finding>,
}

impl Report {
    /// Starts a group of findings.
    pub(super) fn section(&mut self, name: &'static str) {
        self.section = name;
    }

    pub(super) fn add(&mut self, level: Level, text: String, detail: &str, fix: Option<Fix>) {
        self.findings.push(Finding {
            section: self.section,
            level,
            text,
            detail: detail.to_owned(),
            fix,
        });
    }

    pub(super) fn ok(&mut self, text: impl Into<String>) {
        self.add(Level::Ok, text.into(), "", None);
    }

    pub(super) fn note(&mut self, text: impl Into<String>, detail: &str) {
        self.add(Level::Note, text.into(), detail, None);
    }

    pub(super) fn note_fix(&mut self, text: impl Into<String>, detail: &str, fix: Fix) {
        self.add(Level::Note, text.into(), detail, Some(fix));
    }

    pub(super) fn problem(&mut self, text: impl Into<String>, detail: &str) {
        self.add(Level::Problem, text.into(), detail, None);
    }

    pub(super) fn problem_fix(&mut self, text: impl Into<String>, detail: &str, fix: Fix) {
        self.add(Level::Problem, text.into(), detail, Some(fix));
    }

    /// Prints the report. Without `verbose` only what needs attention is
    /// listed, problems first; with it, every check in the order it ran,
    /// each with its explanation.
    pub(super) fn print(&self, verbose: bool) {
        let shown: Vec<&Finding> = if verbose {
            self.findings.iter().collect()
        } else {
            let of = |level| self.findings.iter().filter(move |f| f.level == level);
            of(Level::Problem)
                .chain(of(Level::Note).filter(|f| f.fix.is_some()))
                .collect()
        };
        if !verbose && shown.is_empty() {
            return;
        }
        let width = shown
            .iter()
            .map(|finding| finding.section.len())
            .max()
            .unwrap_or(0);
        // Under the third column.
        let indent = " ".repeat(9 + width + 2);
        for finding in &shown {
            // The word is padded before it is coloured.
            let level = match finding.level {
                Level::Ok => output::paint(Paint::Green, "ok     "),
                Level::Note => output::paint(Paint::Yellow, "note   "),
                Level::Problem => output::paint(Paint::Red, "problem"),
            };
            println!(
                "{level}  {:<width$}  {}",
                finding.section,
                output::plain(&finding.text)
            );
            if verbose {
                for line in wrap(
                    &finding.detail,
                    78usize.saturating_sub(indent.len()).max(40),
                ) {
                    println!(
                        "{indent}{}",
                        output::paint(Paint::Dim, &output::plain(&line))
                    );
                }
            }
            let fix = match &finding.fix {
                Some(Fix::Run(command)) => command.clone(),
                Some(Fix::AsRoot(command)) => format!("sudo {command}"),
                None => continue,
            };
            println!(
                "{indent}fix: {}",
                output::paint(Paint::Cyan, &output::plain(&fix))
            );
        }
        if !verbose {
            return;
        }
        if !shown.is_empty() {
            println!();
        }
        let (problems, notes) = (self.count(Level::Problem), self.count(Level::Note));
        let mut summary = count(problems, "problem");
        if notes > 0 {
            summary.push_str(&format!(", {}", count(notes, "note")));
        }
        let passed = format!(", {} ok.", self.count(Level::Ok));
        let colour = if problems == 0 {
            Paint::Green
        } else {
            Paint::Red
        };
        println!("{}{passed}", output::paint(colour, &summary));
    }

    fn count(&self, level: Level) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.level == level)
            .count()
    }

    pub(super) fn problems(&self) -> usize {
        self.count(Level::Problem)
    }
}

/// Breaks sentences into lines of at most `width` characters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}
