use vaultd_proto::Class;

use super::*;
use crate::subject::pidfd_open;
use crate::vault::tests::new_vault;

pub(crate) fn subject(class: Class, instance: u64) -> Subject {
    Subject {
        instance,
        pid: 4242,
        uid: 1000,
        exe: "/usr/lib/chromium/chromium".into(),
        sha256: Some([7; 32]),
        package: (class == Class::Package).then(|| "chromium".to_owned()),
        sandbox: (class == Class::Sandboxed)
            .then(|| ("flatpak".to_owned(), "org.example.App".to_owned())),
        class,
        flags: Vec::new(),
        unit: None,
        ancestry: Vec::new(),
        script: None,
    }
}

fn new_grant<'a>(
    subject: &'a Subject,
    pidfd: &'a OwnedFd,
    object: ObjectMatch,
    lifetime: Lifetime,
) -> NewGrant<'a> {
    NewGrant {
        subject,
        pidfd: pidfd.as_fd(),
        object,
        ops: Ops::ALL,
        level: None,
        lifetime,
        origin: Origin::Creator,
    }
}

#[test]
fn a_package_grant_survives_a_new_process_and_a_reload() {
    let (_dir, vault, _code, collection) = new_vault("grants-package");
    let me = pidfd_open(std::process::id()).unwrap();
    let item = Id::random();
    let mut grants = Grants::default();

    let first = subject(Class::Package, 1);
    let grant = grants
        .add(
            &vault,
            new_grant(&first, &me, ObjectMatch::Item(item), Lifetime::Persistent),
        )
        .unwrap();
    assert_eq!(grant.lifetime, Lifetime::Persistent);
    assert!(matches!(grant.subject, SubjectMatch::Package { .. }));

    // A later process of the same package, after the store was reloaded.
    let later = subject(Class::Package, 2);
    grants.load(&vault).unwrap();
    assert!(
        grants
            .find(&later, Some(&item), &collection, Op::Read, None)
            .is_some()
    );
    assert!(
        grants
            .find(&later, Some(&Id::random()), &collection, Op::Read, None)
            .is_none()
    );

    // Another program does not inherit it, nor does the same path once
    // it stops being the packaged file.
    let mut other = subject(Class::Package, 3);
    other.package = Some("not-chromium".into());
    assert!(
        grants
            .find(&other, Some(&item), &collection, Op::Read, None)
            .is_none()
    );
    let copy = subject(Class::UserBinary, 4);
    assert!(
        grants
            .find(&copy, Some(&item), &collection, Op::Read, None)
            .is_none()
    );

    grants.used(&vault, &grant.id, Op::Read);
    grants.load(&vault).unwrap();
    assert_eq!(grants.list()[0].uses, 1);

    assert!(grants.revoke(&vault, &grant.id).unwrap().is_some());
    grants.load(&vault).unwrap();
    assert!(grants.list().is_empty());
}

#[test]
fn class_caps_the_lifetime_and_short_grants_stay_in_memory() {
    let (_dir, vault, _code, collection) = new_vault("grants-caps");
    let me = pidfd_open(std::process::id()).unwrap();
    let item = Id::random();
    let mut grants = Grants::default();

    let script = subject(Class::Interpreter, 10);
    let grant = grants
        .add(
            &vault,
            new_grant(&script, &me, ObjectMatch::Item(item), Lifetime::Persistent),
        )
        .unwrap();
    assert_eq!(grant.lifetime, Lifetime::Process);
    assert_eq!(grant.subject, SubjectMatch::Instance(10));

    // Another run of the same interpreter is another process.
    let rerun = subject(Class::Interpreter, 11);
    assert!(
        grants
            .find(&rerun, Some(&item), &collection, Op::Read, None)
            .is_none()
    );
    assert!(
        grants
            .find(&script, Some(&item), &collection, Op::Read, None)
            .is_some()
    );

    let opaque = subject(Class::Opaque, 12);
    let once = grants
        .add(
            &vault,
            new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Persistent),
        )
        .unwrap();
    assert_eq!(once.lifetime, Lifetime::Once);
    grants.used(&vault, &once.id, Op::Read);
    assert!(
        grants
            .find(&opaque, Some(&item), &collection, Op::Read, None)
            .is_none()
    );

    // One that does not cover reading is spent by its first use.
    let mut write_only = new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once);
    write_only.ops = Ops {
        read: false,
        write: true,
        delete: false,
    };
    let once = grants.add(&vault, write_only).unwrap();
    grants.used(&vault, &once.id, Op::Write);
    assert!(
        grants
            .find(&opaque, Some(&item), &collection, Op::Write, None)
            .is_none()
    );

    // Nothing above reached the database.
    grants.load(&vault).unwrap();
    assert!(grants.list().is_empty());
}

#[test]
fn a_grant_for_once_covers_the_reads_of_one_request_and_then_ends() {
    let (_dir, vault, _code, collection) = new_vault("grants-once-window");
    let me = pidfd_open(std::process::id()).unwrap();
    let item = Id::random();
    let mut grants = Grants::default();

    let opaque = subject(Class::Opaque, 40);
    let once = grants
        .add(
            &vault,
            new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once),
        )
        .unwrap();
    let found = grants.find_once(&opaque, Some(&item), &collection, Op::Read, None);
    assert_eq!(found.map(|grant| grant.id), Some(once.id));
    // GetSecrets, and right after it GetSecret for the same item.
    for _ in 0..3 {
        let found = grants.find(&opaque, Some(&item), &collection, Op::Read, None);
        assert_eq!(found.map(|grant| grant.id), Some(once.id));
        grants.read_with(&vault, &once.id);
        grants.sweep();
    }
    // Where a rule asks every time, one answer was one read.
    assert!(
        grants
            .find_once(&opaque, Some(&item), &collection, Op::Read, None)
            .is_none()
    );
    // Reading only, of that item only, by that process only.
    assert!(
        grants
            .find(&opaque, Some(&item), &collection, Op::Write, None)
            .is_none()
    );
    assert!(
        grants
            .find(&opaque, Some(&Id::random()), &collection, Op::Read, None)
            .is_none()
    );
    let another = subject(Class::Opaque, 41);
    assert!(
        grants
            .find(&another, Some(&item), &collection, Op::Read, None)
            .is_none()
    );

    // A grant for once given meanwhile, to delete, is one of its own
    // and is not held to reading by the window of the first.
    let mut delete = new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once);
    delete.ops = Ops {
        read: false,
        write: false,
        delete: true,
    };
    let delete = grants.add(&vault, delete).unwrap();
    assert_ne!(delete.id, once.id);
    let found = grants.find(&opaque, Some(&item), &collection, Op::Delete, None);
    assert_eq!(found.map(|grant| grant.id), Some(delete.id));
    grants.used(&vault, &delete.id, Op::Delete);
    assert!(
        grants
            .find(&opaque, Some(&item), &collection, Op::Delete, None)
            .is_none()
    );

    // When the window has closed it covers nothing, and goes.
    grants
        .spent
        .insert(once.id, Instant::now() - Duration::from_millis(1));
    assert!(
        grants
            .find(&opaque, Some(&item), &collection, Op::Read, None)
            .is_none()
    );
    grants.sweep();
    assert!(grants.list().is_empty());
    assert!(grants.spent.is_empty());

    // It ends with its process too, window or not.
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pidfd = pidfd_open(child.id()).unwrap();
    let script = subject(Class::Opaque, 42);
    let once = grants
        .add(
            &vault,
            new_grant(&script, &pidfd, ObjectMatch::Item(item), Lifetime::Once),
        )
        .unwrap();
    grants.read_with(&vault, &once.id);
    child.kill().unwrap();
    child.wait().unwrap();
    grants.sweep();
    assert!(grants.list().is_empty());
    assert!(grants.spent.is_empty());
}

#[test]
fn grants_merge_cover_collections_and_follow_their_object() {
    let (_dir, vault, _code, collection) = new_vault("grants-merge");
    let me = pidfd_open(std::process::id()).unwrap();
    let item = Id::random();
    let mut grants = Grants::default();
    let app = subject(Class::Sandboxed, 20);

    let mut read_only = new_grant(&app, &me, ObjectMatch::Item(item), Lifetime::Session);
    read_only.ops = Ops::READ;
    let first = grants.add(&vault, read_only).unwrap();
    assert!(
        grants
            .find(&app, Some(&item), &collection, Op::Write, None)
            .is_none()
    );
    let second = grants
        .add(
            &vault,
            new_grant(&app, &me, ObjectMatch::Item(item), Lifetime::Session),
        )
        .unwrap();
    assert_eq!(first.id, second.id);
    assert!(
        grants
            .find(&app, Some(&item), &collection, Op::Write, None)
            .is_some()
    );

    grants
        .add(
            &vault,
            new_grant(
                &app,
                &me,
                ObjectMatch::Collection(collection),
                Lifetime::Persistent,
            ),
        )
        .unwrap();
    let elsewhere = Id::random();
    assert!(
        grants
            .find(&app, Some(&elsewhere), &collection, Op::Read, None)
            .is_some()
    );
    assert!(
        grants
            .find(&app, None, &collection, Op::Write, None)
            .is_some()
    );
    assert!(
        grants
            .find(&app, Some(&elsewhere), &Id::random(), Op::Read, None)
            .is_none()
    );

    grants
        .forget(&vault, ObjectMatch::Collection(collection))
        .unwrap();
    grants.forget(&vault, ObjectMatch::Item(item)).unwrap();
    assert!(grants.list().is_empty());
    grants.load(&vault).unwrap();
    assert!(grants.list().is_empty());
}

#[test]
fn grants_of_an_exited_process_are_swept() {
    let (_dir, vault, _code, collection) = new_vault("grants-sweep");
    let mut child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pidfd = pidfd_open(child.id()).unwrap();
    let item = Id::random();
    let mut grants = Grants::default();
    let script = subject(Class::Interpreter, 30);

    grants
        .add(
            &vault,
            new_grant(&script, &pidfd, ObjectMatch::Item(item), Lifetime::Process),
        )
        .unwrap();
    grants.sweep();
    assert!(
        grants
            .find(&script, Some(&item), &collection, Op::Read, None)
            .is_some()
    );

    child.kill().unwrap();
    child.wait().unwrap();
    grants.sweep();
    assert!(grants.list().is_empty());
}
