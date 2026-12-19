use super::*;
use DesktopCall as D;

fn open(client: &mut Client) -> DesktopStatus {
    let Reply::Desktop(Some(status)) = client.call(Call::Desktop(D::Open)).unwrap() else {
        panic!()
    };
    status
}

fn verify_for(client: &mut Client, purpose: DesktopPurpose) {
    client
        .call(Call::Desktop(D::Verify {
            purpose,
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
}

fn personal(client: &mut Client) -> PersonalTarget {
    let Reply::Item(item) = client
        .call(Call::CreatePersonal(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Example".into(),
            attrs: Attrs::from([
                ("vaultd:personal".into(), Id::random().to_string()),
                ("vaultd:kind".into(), "token".into()),
            ]),
            secret: Secret::from("sample"),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    else {
        panic!()
    };
    PersonalTarget {
        id: item.id,
        revision: item.revision.unwrap(),
    }
}

#[test]
fn desktop_lease_is_scoped_and_approval_is_targeted_and_single_use() {
    let (daemon, mut client) = Daemon::initialised("desktop-scope");
    let mut other = daemon.connect();
    assert_eq!(
        code(other.call(Call::Desktop(D::Open))),
        ErrorCode::NeedsConsent
    );
    let status = open(&mut client);
    assert_eq!(status.settings, DesktopSettings::default());
    assert!(status.remaining_ms > 290_000);
    let target = personal(&mut client);
    let second = personal(&mut client);
    let Reply::Status(st) = client.call(Call::Status).unwrap() else {
        panic!()
    };
    assert!(!st.authenticated && st.verification_ms == 0);
    for call in [
        Call::NewRecoveryCode,
        Call::Check,
        Call::GetSecret(ById { id: target.id }),
        Call::GetPolicy,
    ] {
        assert_eq!(code(client.call(call)), ErrorCode::Denied);
    }
    client
        .call(Call::Desktop(D::Activity { age_ms: 0 }))
        .unwrap();
    assert_eq!(
        code(client.call(Call::RevealPersonal(target))),
        ErrorCode::NeedsConsent
    );
    verify_for(&mut client, DesktopPurpose::Reveal(target));
    assert_eq!(
        code(client.call(Call::RevealPersonal(second))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(
        code(client.call(Call::RevealPersonal(target))),
        ErrorCode::NeedsConsent
    );
    verify_for(&mut client, DesktopPurpose::Reveal(target));
    assert_eq!(
        code(other.call(Call::RevealPersonal(target))),
        ErrorCode::NeedsConsent
    );
    assert!(matches!(
        client.call(Call::RevealPersonal(target)),
        Ok(Reply::Secret(_))
    ));
    assert_eq!(
        code(client.call(Call::RevealPersonal(target))),
        ErrorCode::NeedsConsent
    );
    assert_eq!(
        code(client.call(Call::DeletePersonal(target))),
        ErrorCode::NeedsConsent
    );
    other.call(Call::Lock).unwrap();
    assert!(
        client
            .call(Call::Desktop(D::Activity { age_ms: 0 }))
            .is_err()
    );
    assert!(
        client
            .call(Call::Inventory(InventoryQuery::default()))
            .is_err()
    );
}

#[test]
fn settings_are_bound_to_the_confirmation_and_retire_other_desktops() {
    let (daemon, mut client) = Daemon::initialised("desktop-settings");
    let mut other = daemon.connect();
    authenticate(&mut other);
    open(&mut other);
    open(&mut client);
    let settings = DesktopSettings {
        reveal: Approval::Recent,
        idle: IdleTimeout::Fifteen,
        ..Default::default()
    };
    let save = || Call::Desktop(D::Configure(settings));
    assert_eq!(code(client.call(save())), ErrorCode::NeedsConsent);
    verify_for(
        &mut client,
        DesktopPurpose::Settings(DesktopSettings::default()),
    );
    assert_eq!(code(client.call(save())), ErrorCode::NeedsConsent);
    verify_for(&mut client, DesktopPurpose::Settings(settings));
    client.call(save()).unwrap();
    assert!(matches!(
        other.call(Call::Desktop(D::Status)),
        Ok(Reply::Desktop(None))
    ));
    let target = personal(&mut client);
    assert!(matches!(
        client.call(Call::RevealPersonal(target)),
        Ok(Reply::Secret(_))
    ));
    assert_eq!(
        code(client.call(Call::DeletePersonal(target))),
        ErrorCode::NeedsConsent
    );
    let mut next = daemon.connect();
    authenticate(&mut next);
    assert_eq!(open(&mut next).settings, settings);
}

#[test]
fn failed_settings_audit_rolls_back_policy_and_locks_all_sessions() {
    let (daemon, mut client) = Daemon::initialised("desktop-settings-fault");
    let mut other = daemon.connect();
    authenticate(&mut other);
    open(&mut other);
    open(&mut client);
    let settings = DesktopSettings {
        screen_lock: false,
        ..Default::default()
    };
    verify_for(&mut client, DesktopPurpose::Settings(settings));
    let db = daemon.database();
    db.execute_batch(
        "CREATE TRIGGER fail_log BEFORE INSERT ON audit
        BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
    )
    .unwrap();
    assert!(client.call(Call::Desktop(D::Configure(settings))).is_err());
    db.execute_batch("DROP TRIGGER fail_log").unwrap();
    assert!(matches!(
        other.call(Call::Desktop(D::Status)),
        Ok(Reply::Desktop(None))
    ));
    let mut next = daemon.connect();
    assert!(
        matches!(next.call(Call::Status), Ok(Reply::Status(st)) if st.state == StoreState::Locked)
    );
    next.call(Call::Unlock(Unlock {
        credential: Credential::Password(Secret::from("pw")),
    }))
    .unwrap();
    assert_eq!(open(&mut next).settings, DesktopSettings::default());
}
