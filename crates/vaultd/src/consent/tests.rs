use super::*;

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn what_a_program_named_cannot_write_lines_of_its_own_into_a_prompt() {
    assert_eq!(shown("Firefox", 64), "Firefox");
    assert_eq!(
        shown("evil\n\nFirefox wants your password\r\x1b[2J\x07", 64),
        "evilFirefox wants your password[2J"
    );
    // Right-to-left override and friends: "exe.txt" must not read "txt.exe".
    assert_eq!(
        shown("a\u{202e}txt.exe\u{202c}\u{200b}\u{feff}", 64),
        "atxt.exe"
    );
    assert_eq!(shown(&"x".repeat(1000), 64).chars().count(), 64);
    assert_eq!(shown("naïve ключ 鍵", 64), "naïve ключ 鍵");
}

#[test]
fn a_requester_names_a_display_not_an_address() {
    let kept = clean_display(map(&[
        ("WAYLAND_DISPLAY", "wayland-1"),
        ("DISPLAY", ":0.0"),
        ("XAUTHORITY", "/run/user/1000/xauth"),
        ("XDG_CURRENT_DESKTOP", "sway:wlroots"),
        ("LANG", "de_DE.UTF-8"),
    ]));
    assert_eq!(kept.len(), 5);

    let dropped = clean_display(map(&[
        // Paths and hosts would send the prompt, and the password typed
        // into it, wherever the requester likes.
        ("WAYLAND_DISPLAY", "/tmp/evil/wayland-0"),
        ("DISPLAY", "evil.example:0"),
        ("XAUTHORITY", "relative"),
        ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/evil"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("LANG", "x\ny"),
    ]));
    assert!(dropped.is_empty(), "{dropped:?}");
    assert!(clean_display(map(&[("WAYLAND_DISPLAY", "../x")])).is_empty());
    assert!(clean_display(map(&[("DISPLAY", ":")])).is_empty());
}

#[test]
fn the_cores_own_display_wins_over_the_requesters() {
    let asked = map(&[("WAYLAND_DISPLAY", "wayland-9"), ("LANG", "fr_FR.UTF-8")]);
    let get = |env: &[(&'static str, OsString)], name: &str| {
        env.iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.to_string_lossy().into_owned())
    };

    let with = |name: &str| match name {
        "WAYLAND_DISPLAY" => Some(OsString::from("wayland-1")),
        "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
        "SECRET_TOKEN" => Some(OsString::from("x")),
        _ => None,
    };
    let env = prompter_env(with, &asked);
    assert_eq!(get(&env, "WAYLAND_DISPLAY").as_deref(), Some("wayland-1"));
    assert_eq!(
        get(&env, "XDG_RUNTIME_DIR").as_deref(),
        Some("/run/user/1000")
    );
    // Nothing of the core's environment leaks beyond the list.
    assert_eq!(get(&env, "SECRET_TOKEN"), None);
    // A locale is harmless to take from the requester.
    assert_eq!(get(&env, "LANG").as_deref(), Some("fr_FR.UTF-8"));

    let env = prompter_env(|_| None, &asked);
    assert_eq!(get(&env, "WAYLAND_DISPLAY").as_deref(), Some("wayland-9"));
}

#[test]
fn cool_downs_double_and_expire() {
    let mut consents = Consents::default();
    let key = (Class::UserBinary, "/home/u/tool".to_owned());
    let start = Instant::now();
    assert_eq!(consents.cooling(&key, start), None);

    consents.cool(key.clone(), Duration::from_secs(5), start);
    assert_eq!(consents.cooling(&key, start), Some(6));
    assert_eq!(consents.cooling(&key, start + Duration::from_secs(5)), None);

    consents.cool(key.clone(), Duration::from_secs(5), start);
    assert_eq!(consents.cooling(&key, start), Some(11));
    for _ in 0..10 {
        consents.cool(key.clone(), Duration::from_secs(5), start);
    }
    assert_eq!(consents.cooling(&key, start), Some(301));

    consents.prune(start + COOLDOWN_MAX + COOLDOWN_MEMORY);
    assert!(consents.cooldowns.is_empty());
    // No cool-down at all when the setting is zero.
    consents.cool(key.clone(), Duration::ZERO, start);
    assert_eq!(consents.cooling(&key, start), None);
}
