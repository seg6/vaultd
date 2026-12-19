//! Inject SQLite errors in the disposable store while using the real daemon.
//! No environment switches or fault hooks exist in the shipped binary.

use super::*;

fn verify(client: &mut Client) {
    assert!(
        matches!(client.call(Call::AuditVerify).unwrap(), Reply::AuditVerify(report) if report.ok)
    );
}

#[test]
fn an_unrecordable_release_returns_no_secret_and_can_be_retried() {
    let (daemon, mut owner) = Daemon::initialised("read-audit");
    let id = add(&mut owner, "default", "example", "sample");
    let db = daemon.database();
    let before = audit(&mut owner).len();
    db.execute_batch(
        "CREATE TRIGGER fail_log BEFORE INSERT ON audit
        BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
    )
    .unwrap();
    assert_eq!(read(&mut owner, id).unwrap_err().code, ErrorCode::Internal);
    assert_eq!(audit(&mut owner).len(), before);
    db.execute_batch("DROP TRIGGER fail_log").unwrap();
    assert_eq!(read(&mut owner, id).unwrap(), "sample");
    assert_eq!(audit(&mut owner).len(), before + 1);
    verify(&mut owner);
}

#[test]
fn a_failed_delete_restores_the_item_grant_and_audit_chain() {
    let (daemon, mut owner) = Daemon::initialised("delete-audit");
    let id = add(&mut owner, "default", "example", "sample");
    let grant = grants(&mut owner)[0].id;
    let db = daemon.database();
    let before = audit(&mut owner).len();
    db.execute_batch(
        "CREATE TRIGGER fail_log BEFORE INSERT ON audit
        BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
    )
    .unwrap();
    assert_eq!(
        code(owner.call(Call::DeleteItem(ById { id }))),
        ErrorCode::Internal
    );
    assert_eq!(audit(&mut owner).len(), before);
    assert!(
        matches!(owner.call(Call::Status).unwrap(), Reply::Status(s) if s.state == StoreState::Locked && !s.authenticated)
    );
    db.execute_batch("DROP TRIGGER fail_log").unwrap();
    lock_and_unlock(&mut owner).unwrap();
    assert!(grants(&mut owner).iter().any(|g| g.id == grant));
    assert_eq!(read(&mut owner, id).unwrap(), "sample");
    verify(&mut owner);
}

#[test]
fn a_commit_failure_discards_the_change_and_all_pending_notifications() {
    let (daemon, mut owner) = Daemon::initialised("commit");
    let db = daemon.database();
    // Deferred foreign keys fail at COMMIT, after every statement succeeded.
    db.execute_batch(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
        CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fail_commit AFTER INSERT ON audit
        BEGIN INSERT INTO child VALUES (1); END;",
    )
    .unwrap();
    owner.call(Call::Subscribe).unwrap();
    let create = || {
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "Example".into(),
            attrs: Attrs::new(),
            secret: Secret::from("sample"),
            content_type: "text/plain".into(),
            replace: false,
        })
    };
    let before = audit(&mut owner).len();
    assert_eq!(code(owner.call(create())), ErrorCode::Internal);
    assert!(matches!(
        owner.next_event(Some(Duration::from_secs(2))).unwrap(),
        Some(Event::Locked)
    ));
    assert_eq!(audit(&mut owner).len(), before);
    db.execute_batch("DROP TRIGGER fail_commit; DROP TABLE child; DROP TABLE parent;")
        .unwrap();
    // The next successful operation provides an ordering barrier for the
    // subscriber. No item event may be queued behind the lock either.
    owner
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("pw")),
        }))
        .unwrap();
    assert!(matches!(
        owner.next_event(Some(Duration::from_secs(2))).unwrap(),
        Some(Event::Unlocked)
    ));
    assert!(matches!(owner.call(Call::Status).unwrap(), Reply::Status(s) if s.items == 0));
    assert!(grants(&mut owner).is_empty());
    let Reply::Item(item) = owner.call(create()).unwrap() else {
        panic!("retry did not return the new item");
    };
    assert!(matches!(
        owner.next_event(Some(Duration::from_secs(2))).unwrap(),
        Some(Event::ItemCreated(event)) if event.id == item.id
    ));
    assert_eq!(grants(&mut owner).len(), 1);
    verify(&mut owner);
}
