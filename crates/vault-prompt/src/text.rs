//! Every word the prompter shows.
//!
//! The core sends facts and this module turns them into sentences, so a
//! requester cannot put words of its own choosing in front of the user.
//!
//! The sentences come from a catalogue per language, compiled into the
//! binary: a file the prompter read at run time would be a file some other
//! program could have written. The language follows the locale; whatever a
//! translation lacks is shown in English.

use fluent_bundle::{FluentArgs, FluentBundle, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;
use vaultd_proto::prompt::{PromptAccess, PromptRequest, PromptSubject, PromptWhat};
use vaultd_proto::{Class, KeyUse, Lifetime, Ops};

const ENGLISH: &str = include_str!("../locales/en.ftl");

/// Translations, by language tag. English is always there underneath.
const TRANSLATIONS: &[(&str, &str)] = &[];

type Bundle = FluentBundle<FluentResource>;

struct Catalogue {
    /// The user's language, if there is a translation for it.
    chosen: Option<Bundle>,
    english: Bundle,
}

fn bundle(tag: &str, source: &str) -> Bundle {
    let language: LanguageIdentifier = tag.parse().unwrap_or_default();
    let mut bundle = FluentBundle::new(vec![language]);
    // Isolation marks around inserted names matter in right-to-left text.
    // English has no use for them, and a translation that does turns them
    // on together with a check that the fonts in use draw them as nothing.
    bundle.set_use_isolating(false);
    let resource = match FluentResource::try_new(source.to_owned()) {
        Ok(resource) => resource,
        // What parsed is still used; the rest falls back to English.
        Err((resource, _)) => resource,
    };
    let _ = bundle.add_resource(resource);
    bundle
}

/// `de_DE.UTF-8@euro` → `de-DE`. `None` for the C locale and anything that
/// is not a locale name.
fn language_tag(locale: &str) -> Option<String> {
    let name = locale.split(['.', '@']).next()?;
    if name.is_empty() || name == "C" || name == "POSIX" {
        return None;
    }
    let tag = name.replace('_', "-");
    tag.parse::<LanguageIdentifier>().ok()?;
    Some(tag)
}

impl Catalogue {
    fn new(locale: Option<&str>, translations: &[(&str, &str)]) -> Catalogue {
        let tag = locale.and_then(language_tag);
        let find = |wanted: &str| {
            translations
                .iter()
                .find(|(tag, _)| tag.eq_ignore_ascii_case(wanted))
        };
        // The exact language and region, else the language alone.
        let chosen = tag
            .as_deref()
            .and_then(|tag| find(tag).or_else(|| find(tag.split('-').next().unwrap_or(tag))));
        Catalogue {
            chosen: chosen.map(|(tag, source)| bundle(tag, source)),
            english: bundle("en", ENGLISH),
        }
    }

    fn get(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        for bundle in self.chosen.iter().chain([&self.english]) {
            let Some(pattern) = bundle.get_message(id).and_then(|message| message.value()) else {
                continue;
            };
            let mut errors = Vec::new();
            let text = bundle.format_pattern(pattern, args, &mut errors);
            if errors.is_empty() {
                return text.into_owned();
            }
        }
        debug_assert!(false, "no usable message {id}");
        id.to_owned()
    }
}

/// The locale messages are shown in, the way gettext picks it.
fn locale() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
}

thread_local! {
    static CATALOGUE: Catalogue = Catalogue::new(locale().as_deref(), TRANSLATIONS);
}

fn plain(id: &str) -> String {
    CATALOGUE.with(|catalogue| catalogue.get(id, None))
}

fn with<'a>(id: &str, args: impl IntoIterator<Item = (&'a str, FluentValue<'a>)>) -> String {
    let args: FluentArgs<'a> = args.into_iter().collect();
    CATALOGUE.with(|catalogue| catalogue.get(id, Some(&args)))
}

pub fn app_title() -> String {
    plain("app-title")
}

pub fn password() -> String {
    plain("password")
}

pub fn cancel() -> String {
    plain("cancel")
}

pub fn deny() -> String {
    plain("deny")
}

pub fn allow() -> String {
    plain("allow")
}

pub fn unlock() -> String {
    plain("unlock")
}

pub fn checking() -> String {
    plain("checking")
}

pub fn wrong_password() -> String {
    plain("wrong-password")
}

pub fn key_fallback() -> String {
    plain("key-fallback")
}

pub fn use_key() -> String {
    plain("use-key")
}

pub fn use_password() -> String {
    plain("use-password")
}

pub fn pin() -> String {
    plain("pin")
}

pub fn polkit_window() -> String {
    plain("polkit-window")
}

/// The prompt's heading: who wants to do something, in a few words.
pub fn polkit_heading(name: Option<&str>) -> String {
    match name {
        Some(name) => with("polkit-heading", [("name", name.into())]),
        None => plain("polkit-heading-unknown"),
    }
}

/// The label of the field for a password, or for what PAM asks for
/// instead in `prompt`.
pub fn polkit_field(prompt: &str, user: &str, other_user: bool) -> String {
    let asked = prompt.trim().trim_end_matches(':').trim();
    let lower = asked.to_lowercase();
    if lower.is_empty() || lower == "password" {
        if other_user {
            with("polkit-password-for", [("user", user.into())])
        } else {
            plain("polkit-password")
        }
    } else if lower.contains("pin") {
        pin()
    } else {
        asked.to_owned()
    }
}

pub fn polkit_touch() -> String {
    plain("polkit-touch")
}

pub fn polkit_wrong() -> String {
    plain("polkit-wrong")
}

pub fn polkit_failed() -> String {
    plain("polkit-failed")
}

pub fn detail_sign_in_as() -> String {
    plain("detail-sign-in-as")
}

pub fn detail_runs() -> String {
    plain("detail-runs")
}

pub fn detail_runs_as() -> String {
    plain("detail-runs-as")
}

pub fn detail_action() -> String {
    plain("detail-action")
}

/// What stands where the middle of a command is left out.
pub fn polkit_command_cut(characters: usize) -> String {
    with("polkit-command-cut", [("count", characters.into())])
}

pub fn detail_program() -> String {
    plain("detail-program")
}

/// polkit's message, which says what is to happen, with its `quotes'
/// made typographic and no full stop at the end.
pub fn polkit_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut open = false;
    let mut before: Option<char> = None;
    for c in message.trim().chars() {
        match c {
            // GNU's `quotes', and systemd's 'quotes' where one starts a
            // word. An apostrophe inside a word stays one.
            '`' => {
                open = true;
                out.push('\u{2018}');
            }
            '\'' if open => {
                open = false;
                out.push('\u{2019}');
            }
            '\'' if before.is_none_or(char::is_whitespace) => {
                open = true;
                out.push('\u{2018}');
            }
            c => out.push(c),
        }
        before = Some(c);
    }
    let trimmed = out.trim_end_matches('.').len();
    out.truncate(trimmed);
    out
}

pub fn key_hint(kind: vaultd_proto::token::KeyKind) -> String {
    use vaultd_proto::token::KeyKind;
    plain(match kind {
        KeyKind::Hardware => "key-hardware",
        KeyKind::Multiple => "key-multiple",
        KeyKind::Phone => "key-phone",
        KeyKind::FaceId => "key-face",
        KeyKind::TouchId => "key-touch-id",
        KeyKind::Fingerprint => "key-fingerprint",
    })
}

pub fn key_touch(request: &PromptRequest) -> String {
    plain(match request.what {
        PromptWhat::Unlock => "key-touch-unlock",
        PromptWhat::Access(_) => "key-touch",
    })
}

pub fn key_no_match() -> String {
    plain("key-no-match")
}

pub fn key_not_enrolled() -> String {
    plain("key-not-enrolled")
}

pub fn key_insert() -> String {
    plain("key-insert")
}

pub fn key_needed() -> String {
    plain("key-needed")
}

pub fn key_pin() -> String {
    plain("key-pin")
}

pub fn window_title(request: &PromptRequest) -> String {
    plain(match request.what {
        PromptWhat::Unlock => "window-unlock",
        PromptWhat::Access(_) => "window-access",
    })
}

/// The label of the one item a request is about, when it is about one item
/// that has a name here. That label is then the heading, and the items are
/// not listed.
pub fn single_label(access: &PromptAccess) -> Option<&str> {
    match access.labels.as_slice() {
        [label] if !access.locked && access.count <= 1 => Some(label),
        _ => None,
    }
}

/// The heading: the item asked for, else how many.
pub fn heading(request: &PromptRequest) -> String {
    match &request.what {
        PromptWhat::Unlock => plain("heading-unlock"),
        PromptWhat::Access(access) => match single_label(access) {
            Some(label) => label.to_owned(),
            None => with(
                if access.locked {
                    "heading-locked"
                } else {
                    "heading-items"
                },
                [("count", access.count.max(1).into())],
            ),
        },
    }
}

/// The line under the heading: who asks, and what for. `name` is the
/// requesting program as the user knows it.
pub fn asks(request: &PromptRequest, name: &str) -> String {
    match &request.what {
        PromptWhat::Unlock => with("asks-unlock", [("name", name.into())]),
        PromptWhat::Access(PromptAccess {
            key_use: Some(key_use),
            ..
        }) => match key_use {
            KeyUse::Login { user } => with(
                "asks-key-login",
                [("name", name.into()), ("user", user.as_str().into())],
            ),
            KeyUse::Signature { namespace } => with(
                "asks-key-signature",
                [
                    ("name", name.into()),
                    ("namespace", namespace.as_str().into()),
                ],
            ),
            KeyUse::Other => with("asks-key-other", [("name", name.into())]),
        },
        PromptWhat::Access(access) => with(
            "asks-access",
            [
                ("name", name.into()),
                ("what", plain(ops(access.ops)).into()),
                ("count", access.count.max(1).into()),
            ],
        ),
    }
}

/// For a request that finds the store locked, that the password opens it.
pub fn locked_note(request: &PromptRequest) -> Option<String> {
    match &request.what {
        PromptWhat::Access(access) if access.locked => Some(plain("locked-note")),
        _ => None,
    }
}

/// The name used for a subject nothing better is known about.
pub fn fallback_name(subject: &PromptSubject) -> String {
    match subject.class {
        Class::Opaque => with("unidentified", [("pid", subject.pid.into())]),
        _ => subject.name.clone(),
    }
}

/// The script an interpreter runs, as the request names it.
pub fn script(subject: &PromptSubject) -> Option<&str> {
    subject.script.as_deref()
}

/// The program that created the items, where the core knows it.
pub fn creator(access: &PromptAccess) -> Option<&str> {
    access.creator.as_deref()
}

fn ops(ops: Ops) -> &'static str {
    match (ops.read, ops.write, ops.delete) {
        (false, false, false) => "ops-none",
        (true, false, false) => "ops-read",
        (false, true, false) => "ops-write",
        (false, false, true) => "ops-delete",
        (true, true, false) => "ops-read-write",
        (true, false, true) => "ops-read-delete",
        (false, true, true) => "ops-write-delete",
        (true, true, true) => "ops-read-write-delete",
    }
}

/// The row for items the request covers beyond those named. A locked
/// store has no rows: the heading counts its items.
pub fn unnamed_items(access: &PromptAccess) -> Option<String> {
    let named = access.labels.len() as u32;
    let rest = access.count.checked_sub(named).filter(|rest| *rest > 0)?;
    let id = match named {
        0 => "unnamed-hidden",
        _ => "unnamed-more",
    };
    Some(with(id, [("count", rest.into())]))
}

/// Front ends of vaultd's own that ask on behalf of others, by the path of
/// their executable. Saying so adds nothing.
fn own_front_end(relayer: &str) -> bool {
    let file = relayer.rsplit('/').next().unwrap_or(relayer);
    file == "vault-session" || file == "vaultd"
}

/// What the details box says, a row each.
#[derive(Debug, PartialEq, Eq)]
pub enum Detail {
    /// The program's path, with the script after it if there is one.
    Program {
        exe: String,
        script: Option<String>,
    },
    /// A process nothing could be read about, by its process id.
    Unknown(u32),
    StartedBy(String),
    /// Another program created the items.
    CreatedBy(String),
    Collection(String),
    /// The path of the program that asked on behalf of this one.
    RelayedBy(String),
}

/// The rows of the details box, leaving out what is the usual case: the
/// default collection, items the asking program created itself, and a
/// request that came through vaultd's own front end. `name` is the
/// program as the user knows it.
pub fn details(request: &PromptRequest, name: &str) -> Vec<Detail> {
    let subject = &request.subject;
    let mut rows = vec![match subject.class {
        Class::Opaque => Detail::Unknown(subject.pid),
        _ => Detail::Program {
            exe: subject.exe.clone(),
            script: script(subject).map(str::to_owned),
        },
    }];
    if let Some(parent) = subject.ancestry.first() {
        rows.push(Detail::StartedBy(parent.clone()));
    }
    if let PromptWhat::Access(access) = &request.what {
        if let Some(creator) = creator(access)
            && creator != subject.name
            && creator != name
        {
            rows.push(Detail::CreatedBy(creator.to_owned()));
        }
        if let Some(collection) = &access.collection
            && !access.default
        {
            rows.push(Detail::Collection(collection.clone()));
        }
    }
    if let Some(relayer) = &request.relayer
        && !own_front_end(relayer)
    {
        rows.push(Detail::RelayedBy(relayer.clone()));
    }
    rows
}

/// The label of a row in the details box.
pub fn detail_label(detail: &Detail) -> String {
    plain(match detail {
        Detail::Program { .. } | Detail::Unknown(_) => "detail-program",
        Detail::StartedBy(_) => "detail-started-by",
        Detail::CreatedBy(_) => "detail-created-by",
        Detail::Collection(_) => "detail-collection",
        Detail::RelayedBy(_) => "detail-relayed-by",
    })
}

/// The value of a row in the details box as words, for what is not a path.
pub fn detail_value(detail: &Detail) -> String {
    match detail {
        Detail::Program { exe, script } => match script {
            Some(script) => format!("{exe} {script}"),
            None => exe.clone(),
        },
        Detail::Unknown(pid) => with("program-unknown", [("pid", (*pid).into())]),
        Detail::StartedBy(value)
        | Detail::CreatedBy(value)
        | Detail::Collection(value)
        | Detail::RelayedBy(value) => value.clone(),
    }
}

/// A caution for subjects whose name proves little; `None` when there is
/// none. `name` is the program as shown; a sandboxed app's caution names
/// its app id. An unlock gives the program nothing of its own, so it has
/// none.
pub fn caution(request: &PromptRequest, name: &str) -> Option<String> {
    if matches!(request.what, PromptWhat::Unlock) {
        return None;
    }
    let subject = &request.subject;
    let id = match subject.class {
        Class::Package | Class::System => return None,
        Class::Sandboxed => "caution-sandboxed",
        Class::UserBinary => "caution-user-binary",
        Class::Interpreter if script(subject).is_some() => "caution-script",
        Class::Interpreter => "caution-runner",
        Class::Opaque => "caution-opaque",
    };
    Some(with(
        id,
        [("name", name.into()), ("id", subject.name.as_str().into())],
    ))
}

/// How a lifetime is read out and described in full.
pub fn lifetime(lifetime: Lifetime) -> String {
    plain(match lifetime {
        Lifetime::Once => "lifetime-once",
        Lifetime::Process => "lifetime-process",
        Lifetime::Session => "lifetime-session",
        Lifetime::Persistent => "lifetime-persistent",
    })
}

pub fn throttled(seconds: u64) -> String {
    match seconds {
        0 | 1 => plain("throttled-moment"),
        n => with("throttled", [("seconds", n.into())]),
    }
}

pub fn closes_in(seconds: u64) -> String {
    with("closes-in", [("seconds", seconds.into())])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(what: PromptWhat, class: Class) -> PromptRequest {
        PromptRequest {
            what,
            subject: PromptSubject {
                class,
                name: "chromium".to_owned(),
                exe: "/usr/lib/chromium/chromium".to_owned(),
                pid: 7,
                ancestry: Vec::new(),
                script: None,
            },
            relayer: None,
            lifetimes: Vec::new(),
            lifetime: Lifetime::Once,
            timeout: 120,
            key: Default::default(),
        }
    }

    fn access(labels: &[&str], count: u32, ops: Ops) -> PromptAccess {
        PromptAccess {
            collection: None,
            labels: labels.iter().map(|label| (*label).to_owned()).collect(),
            count,
            ops,
            locked: false,
            key_use: None,
            creator: None,
            default: false,
        }
    }

    #[test]
    fn one_item_is_the_heading_and_the_program_wants_it() {
        let one = request(
            PromptWhat::Access(access(&["GitHub token"], 1, Ops::READ)),
            Class::Package,
        );
        assert_eq!(heading(&one), "GitHub token");
        assert_eq!(asks(&one, "git"), "git wants to read it");
        let many = request(
            PromptWhat::Access(access(&["a", "b", "c"], 4, Ops::ALL)),
            Class::Package,
        );
        assert_eq!(heading(&many), "4 items");
        assert_eq!(
            asks(&many, "Chromium"),
            "Chromium wants to read, change and delete them"
        );
        assert_eq!(single_label(&access(&["a", "b"], 2, Ops::READ)), None);
    }

    #[test]
    fn a_request_to_sign_says_what_for() {
        let ask = |key_use| {
            let mut access = access(&["work laptop"], 1, Ops::READ);
            access.key_use = Some(key_use);
            let request = request(PromptWhat::Access(access), Class::Package);
            (heading(&request), asks(&request, "ssh"))
        };
        assert_eq!(
            ask(KeyUse::Login { user: "git".into() }),
            (
                "work laptop".to_owned(),
                "ssh wants to log in as git with it".to_owned()
            )
        );
        assert_eq!(
            ask(KeyUse::Signature {
                namespace: "git".into()
            })
            .1,
            "ssh wants to sign for git with it"
        );
        assert_eq!(ask(KeyUse::Other).1, "ssh wants to sign something with it");
    }

    #[test]
    fn an_unlock_says_who_needs_it_and_not_what_for() {
        let unlock = request(PromptWhat::Unlock, Class::Package);
        assert_eq!(heading(&unlock), "Unlock the store");
        assert_eq!(asks(&unlock, "git"), "git needs the store to be unlocked");
        assert_eq!(window_title(&unlock), "Unlock the store");
        assert_eq!(locked_note(&unlock), None);
    }

    #[test]
    fn a_locked_store_is_said_once_to_open_with_the_password() {
        let mut what = access(&[], 2, Ops::READ);
        what.locked = true;
        let locked = request(PromptWhat::Access(what.clone()), Class::Package);
        assert_eq!(heading(&locked), "2 items in the store");
        assert_eq!(
            locked_note(&locked).as_deref(),
            Some("Store locked. The store password also unlocks it.")
        );
        // The heading counts them; there is no row saying so again.
        what.count = 1;
        let locked = request(PromptWhat::Access(what), Class::Package);
        assert_eq!(heading(&locked), "An item in the store");
    }

    #[test]
    fn items_without_a_name_are_counted() {
        assert_eq!(unnamed_items(&access(&["a", "b"], 2, Ops::READ)), None);
        assert_eq!(
            unnamed_items(&access(&["a", "b"], 3, Ops::READ)).as_deref(),
            Some("and one more")
        );
        assert_eq!(
            unnamed_items(&access(&[], 5, Ops::READ)).as_deref(),
            Some("Names hidden from this program")
        );
        // A count below the number of labels is the core's mistake, not a panic.
        assert_eq!(unnamed_items(&access(&["a", "b"], 1, Ops::READ)), None);
    }

    #[test]
    fn details_leave_out_the_usual_case() {
        let mut what = access(&["GitHub token"], 1, Ops::READ);
        what.collection = Some("Login".to_owned());
        what.default = true;
        what.creator = Some("chromium".to_owned());
        let mut request = request(PromptWhat::Access(what), Class::Package);
        request.subject.ancestry = vec!["git".to_owned(), "fish".to_owned()];
        request.relayer = Some("/usr/lib/vaultd/vault-session".to_owned());
        // The program made the item, in the default collection, and asked
        // through vaultd's own front end.
        assert_eq!(
            details(&request, "Chromium"),
            [
                Detail::Program {
                    exe: "/usr/lib/chromium/chromium".to_owned(),
                    script: None
                },
                Detail::StartedBy("git".to_owned()),
            ]
        );
        request.relayer = Some("/usr/bin/vaultd".to_owned());
        assert_eq!(details(&request, "Chromium").len(), 2);

        // Not the default collection, though its label says Default.
        let PromptWhat::Access(what) = &mut request.what else {
            unreachable!()
        };
        what.collection = Some("Default".to_owned());
        what.default = false;
        what.creator = Some("firefox".to_owned());
        request.relayer = Some("/usr/bin/kwalletd-shim".to_owned());
        let rows = details(&request, "Chromium");
        assert_eq!(
            rows[2..],
            [
                Detail::CreatedBy("firefox".to_owned()),
                Detail::Collection("Default".to_owned()),
                Detail::RelayedBy("/usr/bin/kwalletd-shim".to_owned()),
            ]
        );
        let labels: Vec<String> = rows.iter().map(detail_label).collect();
        assert_eq!(
            labels,
            [
                "Program",
                "Started by",
                "Created by",
                "Collection",
                "Relayed by"
            ]
        );
    }

    #[test]
    fn an_unidentified_process_is_given_by_its_pid() {
        let request = request(PromptWhat::Unlock, Class::Opaque);
        let rows = details(&request, "x");
        assert_eq!(rows, [Detail::Unknown(7)]);
        assert_eq!(detail_value(&rows[0]), "process 7, executable not readable");
        assert_eq!(fallback_name(&request.subject), "Process 7");
    }

    #[test]
    fn cautions_name_the_program_and_never_a_category() {
        let one = || PromptWhat::Access(access(&["a"], 1, Ops::READ));
        for class in [Class::Package, Class::System] {
            assert!(caution(&request(one(), class), "x").is_none());
        }
        // An unlock gives the program nothing to be cautious about.
        assert!(caution(&request(PromptWhat::Unlock, Class::Opaque), "x").is_none());
        let mut asked = request(one(), Class::Interpreter);
        assert_eq!(
            caution(&asked, "secret-tool").as_deref(),
            Some("Any program can run secret-tool")
        );
        asked.subject.script = Some("/home/user/ss.py".to_owned());
        assert_eq!(
            caution(&asked, "python3").as_deref(),
            Some("Any script python3 runs gets this")
        );
        let said = caution(&request(one(), Class::UserBinary), "sync").unwrap();
        assert_eq!(
            said,
            "sync is not from a package; your programs can replace it"
        );
        // A sandboxed app is named by the app id its sandbox gives.
        let mut asked = request(one(), Class::Sandboxed);
        asked.subject.name = "app.ilo.browser".to_owned();
        assert_eq!(
            caution(&asked, "app.ilo.browser").as_deref(),
            Some("app.ilo.browser is the app’s own claim, not verified")
        );
        assert!(caution(&request(one(), Class::Opaque), "x").is_some());
    }

    #[test]
    fn every_message_is_in_the_english_catalogue() {
        // A missing message panics in a debug build, so using each one once
        // is the check.
        let mut texts = vec![
            app_title(),
            password(),
            cancel(),
            deny(),
            allow(),
            unlock(),
            checking(),
            wrong_password(),
            throttled(1),
            throttled(2),
            throttled(30),
            closes_in(1),
            closes_in(9),
        ];
        for lifetime in [
            Lifetime::Once,
            Lifetime::Process,
            Lifetime::Session,
            Lifetime::Persistent,
        ] {
            texts.push(super::lifetime(lifetime));
        }
        for class in [
            Class::Package,
            Class::System,
            Class::Sandboxed,
            Class::UserBinary,
            Class::Interpreter,
            Class::Opaque,
        ] {
            let mut request = request(PromptWhat::Unlock, class);
            request.subject.ancestry = vec!["bash".to_owned()];
            request.relayer = Some("relay".to_owned());
            texts.extend(
                details(&request, "x")
                    .iter()
                    .flat_map(|row| [detail_label(row), detail_value(row)]),
            );
            texts.extend([
                fallback_name(&request.subject),
                window_title(&request),
                heading(&request),
                asks(&request, "x"),
            ]);
            request.what = PromptWhat::Access(access(&["a"], 1, Ops::READ));
            texts.extend(caution(&request, "x"));
            request.subject.script = Some("a.py".to_owned());
            texts.extend(caution(&request, "x"));
        }
        for bits in 0..8u8 {
            let ops = Ops {
                read: bits & 1 != 0,
                write: bits & 2 != 0,
                delete: bits & 4 != 0,
            };
            for count in [1, 5] {
                let mut what = access(&[], count, ops);
                what.collection = Some("Login".to_owned());
                what.creator = Some("git".to_owned());
                let ask = request(PromptWhat::Access(what.clone()), Class::Package);
                texts.extend([heading(&ask), asks(&ask, "x"), window_title(&ask)]);
                texts.extend(
                    details(&ask, "x")
                        .iter()
                        .flat_map(|row| [detail_label(row), detail_value(row)]),
                );
                texts.extend(unnamed_items(&what));
                what.locked = true;
                let ask = request(PromptWhat::Access(what.clone()), Class::Package);
                texts.extend([heading(&ask)]);
                texts.extend(locked_note(&ask));
                what.labels = vec!["a".to_owned()];
                what.count += 1;
                texts.extend(unnamed_items(&what));
            }
        }
        assert!(texts.iter().all(|text| !text.is_empty()));
        assert_eq!(
            throttled(30),
            "Too many wrong passwords. Try again in 30 seconds."
        );
        assert_eq!(closes_in(1), "This request closes in 1 second");
        assert_eq!(closes_in(25), "This request closes in 25 seconds");
        // The prompt calls it the store, as vaultctl does.
        for text in &texts {
            assert!(!text.to_lowercase().contains("vault "), "{text}");
            assert!(!text.contains("secret "), "{text}");
            assert!(!text.contains('\u{00b7}'), "{text}");
        }
    }

    #[test]
    fn a_translation_is_picked_by_locale_and_falls_back_to_english() {
        let german = [(
            "de",
            "allow = Erlauben\ncloses-in = Schließt in { $seconds } s\n",
        )];
        let seconds = || {
            let mut args = FluentArgs::new();
            args.set("seconds", 7);
            args
        };
        for locale in ["de_DE.UTF-8", "de", "de_AT@euro"] {
            let catalogue = Catalogue::new(Some(locale), &german);
            assert_eq!(catalogue.get("allow", None), "Erlauben");
            assert_eq!(
                catalogue.get("closes-in", Some(&seconds())),
                "Schließt in 7 s"
            );
            // Not translated yet.
            assert_eq!(catalogue.get("deny", None), "Deny");
        }
        for locale in [
            None,
            Some("C"),
            Some("POSIX"),
            Some("fr_FR.UTF-8"),
            Some("../../etc"),
        ] {
            let catalogue = Catalogue::new(locale, &german);
            assert_eq!(catalogue.get("allow", None), "Allow");
        }
        // A translation with a mistake in one message loses that message only.
        let broken = [("de", "allow = Erlauben\ndeny = { $nichts }\ncancel = {\n")];
        let catalogue = Catalogue::new(Some("de"), &broken);
        assert_eq!(catalogue.get("allow", None), "Erlauben");
        assert_eq!(catalogue.get("deny", None), "Deny");
        assert_eq!(catalogue.get("cancel", None), "Cancel");
    }

    #[test]
    fn locale_names_become_language_tags() {
        assert_eq!(language_tag("pt_BR.UTF-8").as_deref(), Some("pt-BR"));
        assert_eq!(language_tag("sr_RS@latin").as_deref(), Some("sr-RS"));
        assert_eq!(language_tag("ja").as_deref(), Some("ja"));
        assert_eq!(language_tag("C.UTF-8"), None);
        assert_eq!(language_tag(""), None);
        assert_eq!(language_tag("not a locale"), None);
    }
}
