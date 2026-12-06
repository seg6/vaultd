//! The files `vaultctl run --env-file` reads.
//!
//! One variable to a line, as in the `.env` files many projects keep:
//!
//! ```text
//! # Comments and blank lines are skipped.
//! DATABASE_URL=postgres://localhost/app
//! export PGPASSWORD=vault:service=postgres,user=app
//! API_TOKEN="vault:4f1c2a9b0d3e"
//! ```
//!
//! A value that starts with `vault:` names an item, by id or by
//! attributes, and the variable gets its secret. Any other value is set
//! as written. The file itself holds no secrets.

use std::fmt;

/// What a variable is set to.
#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    /// The secret of an item: an item id, or attributes as
    /// key=value,key=value.
    Item(String),
    /// Text, set as it is.
    Plain(String),
}

/// What is wrong with a line.
#[derive(Debug, PartialEq, Eq)]
pub struct LineError {
    pub line: usize,
    pub what: String,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.what)
    }
}

/// The prefix of a value that names an item.
const ITEM: &str = "vault:";

pub fn parse(text: &str) -> Result<Vec<(String, Value)>, LineError> {
    let mut vars = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let error = |what: String| LineError {
            line: index + 1,
            what,
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((name, value)) = line.split_once('=') else {
            return Err(error("expected NAME=VALUE".into()));
        };
        let name = name.trim_end();
        if !is_name(name) {
            return Err(error(format!(
                "{name:?} is not a variable name: letters, digits and _, not starting with a digit"
            )));
        }
        let value = unquote(value.trim_start()).map_err(error)?;
        if value.contains('\0') {
            return Err(error(format!("{name}: a value cannot contain a NUL byte")));
        }
        let value = match value.strip_prefix(ITEM) {
            Some("") => return Err(error(format!("{name}: {ITEM} names no item"))),
            Some(item) => Value::Item(item.to_owned()),
            None => Value::Plain(value.to_owned()),
        };
        vars.push((name.to_owned(), value));
    }
    Ok(vars)
}

fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A value without the quotes around it. Nothing inside quotes is
/// special: what is between them is the value. An unquoted value ends
/// before a ` #` comment.
fn unquote(value: &str) -> Result<&str, String> {
    for quote in ['"', '\''] {
        if let Some(rest) = value.strip_prefix(quote) {
            let Some((inner, after)) = rest.split_once(quote) else {
                return Err(format!("the {quote} that opens the value is never closed"));
            };
            let after = after.trim_start();
            if !after.is_empty() && !after.starts_with('#') {
                return Err(format!("text after the closing {quote}: {after:?}"));
            }
            return Ok(inner);
        }
    }
    let value = match value.find(" #") {
        Some(comment) => &value[..comment],
        None => value,
    };
    Ok(value.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &str) -> Value {
        Value::Plain(text.into())
    }

    fn item(text: &str) -> Value {
        Value::Item(text.into())
    }

    #[test]
    fn references_are_items_and_the_rest_is_set_as_written() {
        let vars = parse(
            "# a project's .env\n\
             \n\
             DATABASE_URL=postgres://localhost/app\n\
             export PGPASSWORD=vault:service=postgres,user=app\n\
             API_TOKEN=\"vault:4f1c2a9b0d3e\"\n\
             GREETING='hello # world'\n\
             EMPTY=\n\
             SPACED = value with spaces  # and a comment\n",
        )
        .unwrap();
        assert_eq!(
            vars,
            [
                ("DATABASE_URL".into(), plain("postgres://localhost/app")),
                ("PGPASSWORD".into(), item("service=postgres,user=app")),
                ("API_TOKEN".into(), item("4f1c2a9b0d3e")),
                ("GREETING".into(), plain("hello # world")),
                ("EMPTY".into(), plain("")),
                ("SPACED".into(), plain("value with spaces")),
            ]
        );
    }

    #[test]
    fn a_bad_line_is_named_by_its_number() {
        for (text, line) in [
            ("A=1\nnot a variable\n", 2),
            ("A=1\n\n1A=2\n", 3),
            ("A=\"open\n", 1),
            ("A='x' y\n", 1),
            ("A=vault:\n", 1),
            ("MY-VAR=x\n", 1),
        ] {
            assert_eq!(parse(text).unwrap_err().line, line, "{text:?}");
        }
    }
}
