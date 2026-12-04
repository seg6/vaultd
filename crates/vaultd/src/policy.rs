//! What happens when no grant covers a request.
//!
//! A policy is an ordered list of rules. Any matching `deny` rule wins
//! outright; otherwise the first matching rule decides, and with no match
//! the answer is to ask for the password and remember nothing.

use vaultd_proto::{Action, Channel, Class, Level, Lifetime, Op, Policy, Rule, SubjectRule};

use crate::error::{Error, Result};
use crate::subject::Subject;

const MAX_RULES: usize = 256;

pub struct Query<'a> {
    pub subject: &'a Subject,
    pub channel: Channel,
    /// The collection's id in hex, followed by its aliases.
    pub collection: &'a [String],
    pub op: Op,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub level: Level,
    /// Longest grant an approval may create.
    pub max_lifetime: Lifetime,
    pub notify: bool,
}

const FALLBACK: Decision = Decision {
    action: Action::Ask,
    level: Level::Password,
    max_lifetime: Lifetime::Once,
    notify: false,
};

pub fn default_policy() -> Policy {
    let ask = |classes: &[Class], max_lifetime, notify| Rule {
        subject: SubjectRule {
            class: Some(classes.to_vec()),
            ..Default::default()
        },
        object: Default::default(),
        op: None,
        channel: None,
        action: Action::Ask,
        level: Some(Level::Password),
        max_lifetime: Some(max_lifetime),
        notify,
    };
    Policy {
        rules: vec![
            ask(
                &[
                    Class::Package,
                    Class::Sandboxed,
                    Class::System,
                    Class::UserBinary,
                ],
                Lifetime::Persistent,
                false,
            ),
            ask(&[Class::Interpreter], Lifetime::Process, true),
            ask(&[Class::Opaque], Lifetime::Once, true),
        ],
    }
}

pub fn validate(policy: &Policy) -> Result<()> {
    if policy.rules.len() > MAX_RULES {
        return Err(Error::invalid(format!(
            "a policy can have at most {MAX_RULES} rules"
        )));
    }
    for (index, rule) in policy.rules.iter().enumerate() {
        let bad = |what: &str| Error::invalid(format!("rule {}: {what}", index + 1));
        let subject = &rule.subject;
        if subject.class.as_ref().is_some_and(Vec::is_empty)
            || subject.package.as_ref().is_some_and(Vec::is_empty)
            || subject.app_id.as_ref().is_some_and(Vec::is_empty)
            || rule.object.collection.as_ref().is_some_and(Vec::is_empty)
            || rule.op.as_ref().is_some_and(Vec::is_empty)
            || rule.channel.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(bad(
                "an empty list matches nothing. Remove the key instead.",
            ));
        }
        if subject.exe.as_ref().is_some_and(String::is_empty) {
            return Err(bad("subject.exe must not be empty"));
        }
        if rule.level == Some(Level::Touch) {
            return Err(Error::Unsupported(format!(
                "rule {}: touch consent requires a FIDO2 keyslot, which this build does not support",
                index + 1
            )));
        }
    }
    Ok(())
}

pub fn evaluate(policy: &Policy, query: &Query<'_>) -> Decision {
    let mut first = None;
    let mut always = None;
    for rule in policy.rules.iter().filter(|rule| matches(rule, query)) {
        if rule.action == Action::Deny {
            return Decision {
                action: Action::Deny,
                notify: rule.notify,
                ..FALLBACK
            };
        }
        if rule.action == Action::AskAlways {
            always.get_or_insert(rule);
        }
        first.get_or_insert(rule);
    }
    // Like a denial, asking every time holds wherever its rule stands:
    // a rule above it that allows does not get around it.
    if let Some(rule) = always {
        return Decision {
            action: Action::AskAlways,
            level: rule.level.unwrap_or(Level::Password),
            max_lifetime: Lifetime::Once,
            notify: rule.notify,
        };
    }
    first.map_or(FALLBACK, |rule| Decision {
        action: rule.action,
        level: rule.level.unwrap_or(Level::Password),
        max_lifetime: rule.max_lifetime.unwrap_or(Lifetime::Once),
        notify: rule.notify,
    })
}

fn matches(rule: &Rule, query: &Query<'_>) -> bool {
    let subject = query.subject;
    let who = &rule.subject;

    // What an opaque subject says about itself cannot be relied on, so only
    // its class can select a rule.
    let names_an_identity = who.package.is_some() || who.exe.is_some() || who.app_id.is_some();
    if names_an_identity && subject.class == Class::Opaque {
        return false;
    }

    who.class
        .as_ref()
        .is_none_or(|classes| classes.contains(&subject.class))
        && who.package.as_ref().is_none_or(|packages| {
            subject.class == Class::Package
                && subject
                    .package
                    .as_ref()
                    .is_some_and(|name| packages.contains(name))
        })
        // A path is a fact about the file system the core sees. Inside a
        // sandbox it is whatever the sandbox was set up to show, and a
        // sandbox is something any program can set up around itself.
        && who.exe.as_ref().is_none_or(|pattern| {
            subject.class != Class::Sandboxed && glob(pattern, &subject.exe)
        })
        && who.app_id.as_ref().is_none_or(|ids| {
            subject
                .sandbox
                .as_ref()
                .is_some_and(|(_, id)| ids.contains(id))
        })
        && rule
            .object
            .collection
            .as_ref()
            .is_none_or(|names| names.iter().any(|name| query.collection.contains(name)))
        && rule.op.as_ref().is_none_or(|ops| ops.contains(&query.op))
        && rule
            .channel
            .as_ref()
            .is_none_or(|channels| channels.contains(&query.channel))
}

/// Matches `text` against a pattern where `*` stands for any run of
/// characters and `?` for exactly one.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            backtrack = Some((p, t));
            p += 1;
        } else if let Some((star, at)) = backtrack {
            p = star + 1;
            t = at + 1;
            backtrack = Some((star, at + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

#[cfg(test)]
mod tests {
    use vaultd_proto::ObjectRule;

    use super::*;
    use crate::grants::tests::subject;

    fn query<'a>(subject: &'a Subject, collection: &'a [String], op: Op) -> Query<'a> {
        Query {
            subject,
            channel: Channel::Direct,
            collection,
            op,
        }
    }

    fn rule(action: Action) -> Rule {
        Rule {
            subject: Default::default(),
            object: Default::default(),
            op: None,
            channel: None,
            action,
            level: None,
            max_lifetime: None,
            notify: false,
        }
    }

    #[test]
    fn glob_matches_paths() {
        assert!(glob("/usr/lib/chromium/*", "/usr/lib/chromium/chromium"));
        assert!(glob("*/chromium", "/usr/lib/chromium/chromium"));
        assert!(glob("/usr/bin/python3.1?", "/usr/bin/python3.13"));
        assert!(glob("*", ""));
        assert!(glob("a*b*c", "a-b-b-c"));
        assert!(!glob("/usr/bin/git", "/usr/bin/git2"));
        assert!(!glob("/usr/bin/?", "/usr/bin/"));
        assert!(!glob("a*b", "a-b-c"));
    }

    #[test]
    fn the_default_policy_asks_and_bounds_lifetimes_by_class() {
        let policy = default_policy();
        validate(&policy).unwrap();
        let names = ["00".to_owned()];
        for (class, lifetime, notify) in [
            (Class::Package, Lifetime::Persistent, false),
            (Class::UserBinary, Lifetime::Persistent, false),
            (Class::Interpreter, Lifetime::Process, true),
            (Class::Opaque, Lifetime::Once, true),
        ] {
            let who = subject(class, 1);
            let decision = evaluate(&policy, &query(&who, &names, Op::Read));
            assert_eq!(decision.action, Action::Ask);
            assert_eq!(decision.level, Level::Password);
            assert_eq!(decision.max_lifetime, lifetime);
            assert_eq!(decision.notify, notify);
        }
        let who = subject(Class::Package, 1);
        assert_eq!(
            evaluate(&Policy::default(), &query(&who, &names, Op::Read)),
            FALLBACK
        );
    }

    #[test]
    fn a_deny_rule_wins_wherever_it_stands() {
        let mut allow = rule(Action::Allow);
        allow.subject.package = Some(vec!["chromium".into()]);
        let mut deny = rule(Action::Deny);
        deny.object = ObjectRule {
            collection: Some(vec!["work".into()]),
        };
        deny.op = Some(vec![Op::Delete]);
        let policy = Policy {
            rules: vec![allow, deny],
        };

        let who = subject(Class::Package, 1);
        let work = ["aa".to_owned(), "work".to_owned()];
        let home = ["bb".to_owned(), "default".to_owned()];
        assert_eq!(
            evaluate(&policy, &query(&who, &work, Op::Read)).action,
            Action::Allow
        );
        assert_eq!(
            evaluate(&policy, &query(&who, &work, Op::Delete)).action,
            Action::Deny
        );
        assert_eq!(
            evaluate(&policy, &query(&who, &home, Op::Delete)).action,
            Action::Allow
        );
    }

    #[test]
    fn identity_keys_never_match_an_opaque_subject() {
        let mut allow = rule(Action::Allow);
        allow.subject.exe = Some("/usr/lib/chromium/*".into());
        let policy = Policy { rules: vec![allow] };
        let names = ["00".to_owned()];

        let real = subject(Class::Package, 1);
        assert_eq!(
            evaluate(&policy, &query(&real, &names, Op::Read)).action,
            Action::Allow
        );
        // Same path, but reported from another mount namespace.
        let staged = subject(Class::Opaque, 2);
        assert_eq!(
            evaluate(&policy, &query(&staged, &names, Op::Read)),
            FALLBACK
        );
        // Same path again, as a sandbox shows it. Any program can build a
        // sandbox with any file at that path.
        let boxed = subject(Class::Sandboxed, 3);
        assert_eq!(
            evaluate(&policy, &query(&boxed, &names, Op::Read)),
            FALLBACK
        );
    }

    #[test]
    fn rules_select_on_channel_and_app_id() {
        let mut relayed = rule(Action::Deny);
        relayed.channel = Some(vec![Channel::Relayed]);
        let mut app = rule(Action::Allow);
        app.subject.app_id = Some(vec!["org.example.App".into()]);
        let policy = Policy {
            rules: vec![relayed, app],
        };
        let names = ["00".to_owned()];

        let sandboxed = subject(Class::Sandboxed, 1);
        let mut q = query(&sandboxed, &names, Op::Read);
        assert_eq!(evaluate(&policy, &q).action, Action::Allow);
        q.channel = Channel::Relayed;
        assert_eq!(evaluate(&policy, &q).action, Action::Deny);
        let packaged = subject(Class::Package, 2);
        assert_eq!(
            evaluate(&policy, &query(&packaged, &names, Op::Read)),
            FALLBACK
        );
    }

    #[test]
    fn validation_rejects_what_cannot_work() {
        let mut touch = rule(Action::Ask);
        touch.level = Some(Level::Touch);
        assert!(matches!(
            validate(&Policy { rules: vec![touch] }),
            Err(Error::Unsupported(_))
        ));

        let mut empty = rule(Action::Allow);
        empty.subject.class = Some(Vec::new());
        assert!(matches!(
            validate(&Policy { rules: vec![empty] }),
            Err(Error::Invalid(_))
        ));
    }
}
