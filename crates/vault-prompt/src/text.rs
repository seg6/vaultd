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

pub fn how_long() -> String {
    plain("how-long")
}

pub fn window_title(request: &PromptRequest) -> String {
    plain(match request.what {
        PromptWhat::Unlock => "window-unlock",
        PromptWhat::Access(_) => "window-access",
    })
}

/// The one sentence that says what is being asked. `name` is the requesting
/// program as the user knows it.
pub fn title(request: &PromptRequest, name: &str) -> String {
    match &request.what {
        PromptWhat::Unlock => plain("title-unlock"),
        PromptWhat::Access(PromptAccess {
            key_use: Some(key_use),
            ..
        }) => match key_use {
            KeyUse::Login { user } => with(
                "title-key-login",
                [("name", name.into()), ("user", user.as_str().into())],
            ),
            KeyUse::Signature { namespace } => with(
                "title-key-signature",
                [
                    ("name", name.into()),
                    ("namespace", namespace.as_str().into()),
                ],
            ),
            KeyUse::Other => with("title-key-other", [("name", name.into())]),
        },
        PromptWhat::Access(access) => with(
            "title-access",
            [
                ("name", name.into()),
                ("what", plain(ops(access.ops)).into()),
                ("count", access.count.max(1).into()),
            ],
        ),
    }
}

/// For an unlock, why the prompt appeared.
pub fn unlock_reason(name: &str) -> String {
    with("unlock-reason", [("name", name.into())])
}

/// The name used for a subject nothing better is known about.
pub fn fallback_name(subject: &PromptSubject) -> String {
    match subject.class {
        Class::Opaque => plain("unidentified"),
        _ => subject.name.clone(),
    }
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

/// The line for items the request covers beyond those named.
pub fn unnamed_items(access: &PromptAccess) -> Option<String> {
    let named = access.labels.len() as u32;
    let rest = access.count.checked_sub(named).filter(|rest| *rest > 0)?;
    let id = match named {
        0 if access.locked => "unnamed-locked",
        0 => "unnamed-hidden",
        _ => "unnamed-more",
    };
    Some(with(id, [("count", rest.into())]))
}

/// What is established about the subject, each fact in a few words.
pub fn provenance(request: &PromptRequest) -> Vec<String> {
    let subject = &request.subject;
    let name = || [("name", subject.name.as_str().into())];
    let mut parts = vec![match subject.class {
        Class::Package => with("from-package", name()),
        Class::System => plain("from-system"),
        Class::Sandboxed => with("from-sandbox", name()),
        Class::UserBinary => plain("from-user-binary"),
        Class::Interpreter => plain("from-interpreter"),
        Class::Opaque => plain("from-opaque"),
    }];
    if let Some(parent) = subject.ancestry.first() {
        parts.push(with("started-by", [("parent", parent.as_str().into())]));
    }
    if let Some(relayer) = &request.relayer {
        parts.push(with(
            "asked-through",
            [("relayer", relayer.as_str().into())],
        ));
    }
    parts
}

/// A caution for subjects whose name proves little; `None` when there is none.
pub fn caution(subject: &PromptSubject) -> Option<String> {
    match subject.class {
        Class::Package | Class::System => None,
        Class::Sandboxed => Some(plain("caution-sandboxed")),
        Class::UserBinary => Some(plain("caution-user-binary")),
        Class::Interpreter => Some(plain("caution-interpreter")),
        Class::Opaque => Some(plain("caution-opaque")),
    }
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

/// The same choice in the space of a button.
pub fn lifetime_short(lifetime: Lifetime) -> String {
    plain(match lifetime {
        Lifetime::Once => "short-once",
        Lifetime::Process => "short-process",
        Lifetime::Session => "short-session",
        Lifetime::Persistent => "short-persistent",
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
        }
    }

    #[test]
    fn a_request_to_sign_says_what_for() {
        let title_for = |key_use| {
            let mut access = access(&["work laptop"], 1, Ops::READ);
            access.key_use = Some(key_use);
            title(&request(PromptWhat::Access(access), Class::Package), "ssh")
        };
        assert_eq!(
            title_for(KeyUse::Login { user: "git".into() }),
            "ssh wants to log in as git with an SSH key"
        );
        assert_eq!(
            title_for(KeyUse::Signature {
                namespace: "git".into()
            }),
            "ssh wants to sign for git with an SSH key"
        );
        assert_eq!(
            title_for(KeyUse::Other),
            "ssh wants to sign something with an SSH key"
        );
    }

    #[test]
    fn the_title_says_who_and_how_many() {
        let one = request(
            PromptWhat::Access(access(&["a"], 1, Ops::READ)),
            Class::Package,
        );
        assert_eq!(title(&one, "Chromium"), "Chromium wants to read a secret");
        let many = request(
            PromptWhat::Access(access(&["a"], 4, Ops::ALL)),
            Class::Package,
        );
        assert_eq!(
            title(&many, "Chromium"),
            "Chromium wants to read, change and delete 4 secrets"
        );
        let unlock = request(PromptWhat::Unlock, Class::Package);
        assert_eq!(title(&unlock, "Chromium"), "Unlock the vault");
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
            Some("5 secrets, names hidden from this program")
        );
        let mut locked = access(&[], 2, Ops::READ);
        locked.locked = true;
        assert_eq!(
            unnamed_items(&locked).as_deref(),
            Some("2 secrets, hidden while the vault is locked")
        );
        // A count below the number of labels is the core's mistake, not a panic.
        assert_eq!(unnamed_items(&access(&["a", "b"], 1, Ops::READ)), None);
    }

    #[test]
    fn provenance_lists_what_is_known() {
        let mut request = request(PromptWhat::Unlock, Class::Interpreter);
        request.subject.ancestry = vec!["bash".to_owned(), "foot".to_owned()];
        request.relayer = Some("the bridge".to_owned());
        assert_eq!(
            provenance(&request),
            [
                "Script runner",
                "started by bash",
                "asked through the bridge"
            ]
        );
    }

    #[test]
    fn only_weakly_named_subjects_carry_a_caution() {
        for class in [Class::Package, Class::System] {
            assert!(caution(&request(PromptWhat::Unlock, class).subject).is_none());
        }
        // A sandbox's name is the sandbox's own word for itself.
        for class in [
            Class::Sandboxed,
            Class::UserBinary,
            Class::Interpreter,
            Class::Opaque,
        ] {
            assert!(caution(&request(PromptWhat::Unlock, class).subject).is_some());
        }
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
            how_long(),
            unlock_reason("x"),
            throttled(1),
            throttled(30),
            closes_in(9),
        ];
        for lifetime in [
            Lifetime::Once,
            Lifetime::Process,
            Lifetime::Session,
            Lifetime::Persistent,
        ] {
            texts.extend([super::lifetime(lifetime), lifetime_short(lifetime)]);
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
            texts.extend(provenance(&request));
            texts.extend([
                fallback_name(&request.subject),
                window_title(&request),
                title(&request, "x"),
            ]);
            texts.extend(caution(&request.subject));
        }
        for bits in 0..8u8 {
            let ops = Ops {
                read: bits & 1 != 0,
                write: bits & 2 != 0,
                delete: bits & 4 != 0,
            };
            for count in [1, 5] {
                let mut what = access(&[], count, ops);
                let ask = request(PromptWhat::Access(what.clone()), Class::Package);
                texts.extend([title(&ask, "x"), window_title(&ask)]);
                texts.extend(unnamed_items(&what));
                what.locked = true;
                texts.extend(unnamed_items(&what));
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
