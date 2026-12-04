//! Object paths of the Secret Service and what each one names.
//!
//! A collection lives at `collection/<id>` and its items below it. The
//! same collection also answers at `aliases/<alias>` and, for clients that
//! hard-code it, the default collection answers at `collection/login`.
//! Paths the service hands out are always the ones made from ids.
//!
//! Next to the Secret Service sits the object the desktop portal calls for
//! sandboxed programs, and below it the requests the portal names.

use vaultd_proto::{CollectionRef, Id};

pub const ROOT: &str = "/org/freedesktop/secrets";
/// Where a portal backend answers.
pub const PORTAL: &str = "/org/freedesktop/portal/desktop";
/// Where KWallet's daemon answers, under its current name and its last.
pub const KWALLET: [&str; 2] = ["/modules/kwalletd6", "/modules/kwalletd5"];
/// The path that stands for "none" in replies.
pub const NONE: &str = "/";

/// What a path names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Service,
    /// A node that only exists to hold children, such as `collection`.
    Folder(Folder),
    Collection(Named),
    Item(Named, Id),
    Session(String),
    Prompt(String),
    /// The portal backend.
    Portal,
    /// A request the portal named, by its whole path.
    PortalRequest(String),
    /// KWallet's daemon, at either of its paths.
    KWallet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Folder {
    /// Everything above the service: `/`, `/org`, `/org/freedesktop`.
    Above,
    /// `/org/freedesktop/portal`.
    Portal,
    /// `/modules`, which holds KWallet's paths.
    Modules,
    Collections,
    Aliases,
    Sessions,
    Prompts,
}

/// A collection as a path names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    Id(Id),
    Alias(String),
}

impl Named {
    pub fn to_ref(&self) -> CollectionRef {
        match self {
            Named::Id(id) => CollectionRef::Id(*id),
            Named::Alias(name) => CollectionRef::Alias(name.clone()),
        }
    }
}

/// A path element the bus accepts and this service could have made.
fn element(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn id(s: &str) -> Option<Id> {
    // Only the form this service prints, so one object has one id path.
    if s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        s.parse().ok()
    } else {
        None
    }
}

pub fn parse(path: &str) -> Option<Target> {
    if matches!(path, "/" | "/org" | "/org/freedesktop") {
        return Some(Target::Folder(Folder::Above));
    }
    if path == "/org/freedesktop/portal" {
        return Some(Target::Folder(Folder::Portal));
    }
    if path == "/modules" {
        return Some(Target::Folder(Folder::Modules));
    }
    if KWALLET.contains(&path) {
        return Some(Target::KWallet);
    }
    if let Some(rest) = path.strip_prefix(PORTAL) {
        return match rest.strip_prefix('/') {
            None if rest.is_empty() => Some(Target::Portal),
            Some(below) if below.len() <= 255 && below.split('/').all(element) => {
                Some(Target::PortalRequest(path.to_owned()))
            }
            _ => None,
        };
    }
    let rest = path.strip_prefix(ROOT)?;
    if rest.is_empty() {
        return Some(Target::Service);
    }
    let mut parts = rest.strip_prefix('/')?.split('/');
    let kind = parts.next()?;
    let first = parts.next();
    let second = parts.next();
    if parts.next().is_some() || [first, second].iter().flatten().any(|part| !element(part)) {
        return None;
    }
    match (kind, first, second) {
        ("collection", None, None) => Some(Target::Folder(Folder::Collections)),
        ("aliases", None, None) => Some(Target::Folder(Folder::Aliases)),
        ("session", None, None) => Some(Target::Folder(Folder::Sessions)),
        ("prompt", None, None) => Some(Target::Folder(Folder::Prompts)),
        ("collection", Some(name), item) => {
            let named = match id(name) {
                Some(id) => Named::Id(id),
                None => Named::Alias(name.to_owned()),
            };
            match item {
                None => Some(Target::Collection(named)),
                Some(item) => Some(Target::Item(named, id(item)?)),
            }
        }
        ("aliases", Some(name), item) => {
            let named = Named::Alias(name.to_owned());
            match item {
                None => Some(Target::Collection(named)),
                Some(item) => Some(Target::Item(named, id(item)?)),
            }
        }
        ("session", Some(name), None) => Some(Target::Session(name.to_owned())),
        ("prompt", Some(name), None) => Some(Target::Prompt(name.to_owned())),
        _ => None,
    }
}

pub fn collection(id: &Id) -> String {
    format!("{ROOT}/collection/{id}")
}

pub fn item(collection: &Id, item: &Id) -> String {
    format!("{ROOT}/collection/{collection}/{item}")
}

pub fn session(name: &str) -> String {
    format!("{ROOT}/session/{name}")
}

pub fn prompt(name: &str) -> String {
    format!("{ROOT}/prompt/{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "000102030405060708090a0b0c0d0e0f";
    const B: &str = "f0e0d0c0b0a090807060504030201000";

    #[test]
    fn paths_this_service_makes_parse_back() {
        let (a, b): (Id, Id) = (A.parse().unwrap(), B.parse().unwrap());
        assert_eq!(parse(ROOT), Some(Target::Service));
        assert_eq!(
            parse(&collection(&a)),
            Some(Target::Collection(Named::Id(a)))
        );
        assert_eq!(parse(&item(&a, &b)), Some(Target::Item(Named::Id(a), b)));
        assert_eq!(parse(&session("s7")), Some(Target::Session("s7".into())));
        assert_eq!(parse(&prompt("p12")), Some(Target::Prompt("p12".into())));
    }

    #[test]
    fn kwallets_daemon_has_two_paths_and_no_more() {
        assert_eq!(parse("/modules/kwalletd6"), Some(Target::KWallet));
        assert_eq!(parse("/modules/kwalletd5"), Some(Target::KWallet));
        assert_eq!(parse("/modules"), Some(Target::Folder(Folder::Modules)));
        assert_eq!(parse("/modules/kwalletd"), None);
        assert_eq!(parse("/modules/kwalletd6/x"), None);
    }

    #[test]
    fn the_portal_and_its_requests_have_their_own_place() {
        assert_eq!(parse(PORTAL), Some(Target::Portal));
        let request = "/org/freedesktop/portal/desktop/request/1_42/t7";
        assert_eq!(
            parse(request),
            Some(Target::PortalRequest(request.to_owned()))
        );
        assert_eq!(
            parse("/org/freedesktop/portal"),
            Some(Target::Folder(Folder::Portal))
        );
        for path in [
            "/org/freedesktop/portal/desktopx",
            "/org/freedesktop/portal/desktop/",
            "/org/freedesktop/portal/desktop/a-b",
            "/org/freedesktop/portal/other",
        ] {
            assert_eq!(parse(path), None, "{path:?}");
        }
    }

    #[test]
    fn aliases_and_the_login_path_name_collections() {
        let b: Id = B.parse().unwrap();
        let alias = |name: &str| Named::Alias(name.to_owned());
        assert_eq!(
            parse("/org/freedesktop/secrets/aliases/default"),
            Some(Target::Collection(alias("default")))
        );
        assert_eq!(
            parse("/org/freedesktop/secrets/collection/login"),
            Some(Target::Collection(alias("login")))
        );
        assert_eq!(
            parse(&format!("/org/freedesktop/secrets/aliases/default/{B}")),
            Some(Target::Item(alias("default"), b))
        );
        assert_eq!(
            parse(&format!("/org/freedesktop/secrets/collection/login/{B}")),
            Some(Target::Item(alias("login"), b))
        );
    }

    #[test]
    fn anything_else_names_nothing() {
        for path in [
            "",
            "/org/freedesktop/secret",
            "/org/freedesktop/secrets/",
            "/org/freedesktop/secretsx",
            "/org/freedesktop/secrets/collection/",
            "/org/freedesktop/secrets/collection/a-b",
            "/org/freedesktop/secrets/collection/login/notanid",
            // Upper case is not how ids are printed.
            "/org/freedesktop/secrets/collection/login/000102030405060708090A0B0C0D0E0F",
            "/org/freedesktop/secrets/collection/login/000102030405060708090a0b0c0d0e0f/x",
            "/org/freedesktop/secrets/session/a/b",
            "/org/freedesktop/secrets/other/a",
            "/org/freedesktop/secrets/collection/%2e%2e",
        ] {
            assert_eq!(parse(path), None, "{path:?}");
        }
        assert_eq!(
            parse("/org/freedesktop"),
            Some(Target::Folder(Folder::Above))
        );
        assert_eq!(
            parse("/org/freedesktop/secrets/collection"),
            Some(Target::Folder(Folder::Collections))
        );
    }
}
