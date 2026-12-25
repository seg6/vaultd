use rusqlite::Connection;

use super::*;

pub(crate) struct TempDir(pub PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "vaultd-test-{name}-{}-{}",
            std::process::id(),
            Id::random()
        ));
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn attrs(pairs: &[(&str, &str)]) -> Attrs {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// A fresh unlocked store with password "pw".
pub(crate) fn new_vault(name: &str) -> (TempDir, Vault, String, Id) {
    let dir = TempDir::new(name);
    let mut vault = Vault::open(&dir.0).unwrap();
    assert_eq!(vault.state(), StoreState::Uninitialised);
    let (code, default) = vault.init(b"pw", KdfParams::TESTING).unwrap();
    (dir, vault, code, default)
}

fn unlock(vault: &mut Vault, credential: Credential) -> bool {
    match vault.unlock_material().unwrap().try_credential(&credential) {
        Some(master) => {
            vault.install_master(master).unwrap();
            true
        }
        None => false,
    }
}

#[test]
fn items_survive_lock_and_reopen() {
    let (dir, mut vault, code, default) = new_vault("reopen");
    let a = attrs(&[("service", "mail"), ("user", "ada")]);
    let id = vault
        .create_item(&default, "Mail", &a, &Secret::from("hunter2"), "text/plain")
        .unwrap();

    vault.lock();
    assert_eq!(vault.state(), StoreState::Locked);
    assert!(matches!(vault.read_secret(&id), Err(Error::Locked)));
    assert!(matches!(vault.item_meta(&id), Err(Error::Locked)));
    // Lookup by attributes still works, through the blind index.
    assert_eq!(vault.find(&a, None).unwrap(), vec![(id, default)]);
    assert_eq!(
        vault
            .resolve(&CollectionRef::Alias("default".into()))
            .unwrap(),
        default
    );

    drop(vault);
    let mut vault = Vault::open(&dir.0).unwrap();
    assert_eq!(vault.state(), StoreState::Locked);
    assert!(!unlock(
        &mut vault,
        Credential::Password(Secret::from("wrong"))
    ));
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));

    let (secret, content_type) = vault.read_secret(&id).unwrap();
    assert_eq!(secret.expose(), b"hunter2");
    assert_eq!(content_type, "text/plain");
    assert_eq!(vault.item_meta(&id).unwrap().attrs, a);

    vault.lock();
    assert!(unlock(
        &mut vault,
        Credential::Recovery(Secret::from(code.to_lowercase().as_str()))
    ));
    assert_eq!(vault.read_secret(&id).unwrap().0.expose(), b"hunter2");
}

#[test]
fn search_matches_subsets_of_attributes() {
    let (_dir, mut vault, _, default) = new_vault("search");
    let secret = Secret::from("x");
    let one = vault
        .create_item(
            &default,
            "one",
            &attrs(&[("a", "1"), ("b", "2")]),
            &secret,
            "",
        )
        .unwrap();
    let two = vault
        .create_item(&default, "two", &attrs(&[("a", "1")]), &secret, "")
        .unwrap();

    let ids = |found: Vec<(Id, Id)>| -> HashSet<Id> { found.into_iter().map(|f| f.0).collect() };

    assert_eq!(
        ids(vault.find(&attrs(&[("a", "1")]), None).unwrap()),
        HashSet::from([one, two])
    );
    assert_eq!(
        ids(vault.find(&attrs(&[("a", "1"), ("b", "2")]), None).unwrap()),
        HashSet::from([one])
    );
    assert!(vault.find(&attrs(&[("a", "2")]), None).unwrap().is_empty());
    // Name and value are framed, so ("ab", "c") is not ("a", "bc").
    assert!(vault.find(&attrs(&[("a1", "")]), None).unwrap().is_empty());
    assert_eq!(
        ids(vault.find(&Attrs::new(), None).unwrap()),
        HashSet::from([one, two])
    );

    assert_eq!(
        vault.find_exact(&default, &attrs(&[("a", "1")])).unwrap(),
        Some(two)
    );
    assert_eq!(
        vault.find_exact(&default, &attrs(&[("b", "2")])).unwrap(),
        None
    );

    vault
        .update_item(
            &two,
            Some("renamed"),
            Some(&attrs(&[("c", "3")])),
            None,
            None,
        )
        .unwrap();
    assert!(ids(vault.find(&attrs(&[("a", "1")]), None).unwrap()) == HashSet::from([one]));
    assert_eq!(vault.item_meta(&two).unwrap().label, "renamed");
    assert_eq!(vault.read_secret(&two).unwrap().0.expose(), b"x");

    vault.delete_item(&one).unwrap();
    assert!(matches!(vault.read_secret(&one), Err(Error::NotFound(_))));
    assert!(vault.find(&attrs(&[("b", "2")]), None).unwrap().is_empty());
}

#[test]
fn ciphertexts_cannot_be_moved_between_rows() {
    let (dir, mut vault, _, default) = new_vault("swap");
    let one = vault
        .create_item(&default, "one", &Attrs::new(), &Secret::from("first"), "")
        .unwrap();
    let two = vault
        .create_item(&default, "two", &Attrs::new(), &Secret::from("second"), "")
        .unwrap();

    let raw = Connection::open(dir.0.join("store.db")).unwrap();
    let ct: Vec<u8> = raw
        .query_row(
            "SELECT secret_ct FROM items WHERE id = ?1",
            [one.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    raw.execute(
        "UPDATE items SET secret_ct = ?1 WHERE id = ?2",
        rusqlite::params![ct, two.as_bytes()],
    )
    .unwrap();

    assert_eq!(vault.read_secret(&one).unwrap().0.expose(), b"first");
    assert!(matches!(vault.read_secret(&two), Err(Error::Corrupt(_))));
}

#[test]
fn a_collection_flipped_to_open_stops_decrypting() {
    let (dir, vault, _, default) = new_vault("flip");
    assert_eq!(
        vault.collection_mode(&default).unwrap(),
        MetadataMode::Private
    );

    let raw = Connection::open(dir.0.join("store.db")).unwrap();
    raw.execute("UPDATE collections SET metadata = 1", [])
        .unwrap();

    assert!(matches!(
        vault.collection_mode(&default),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn aliases_move_and_collections_delete() {
    let (_dir, mut vault, _, default) = new_vault("alias");
    let other = vault
        .create_collection("Work", MetadataMode::Open, Some("work"))
        .unwrap();
    assert_eq!(other.aliases, ["work"]);
    assert_eq!(other.label.as_deref(), Some("Work"));

    vault.set_alias("default", Some(other.id)).unwrap();
    assert_eq!(
        vault
            .resolve(&CollectionRef::Alias("default".into()))
            .unwrap(),
        other.id
    );
    assert!(vault.collection_info(&default).unwrap().aliases.is_empty());

    let item = vault
        .create_item(&other.id, "x", &Attrs::new(), &Secret::from("s"), "")
        .unwrap();
    vault.delete_collection(&other.id).unwrap();
    assert!(matches!(vault.read_secret(&item), Err(Error::NotFound(_))));
    assert!(
        vault
            .resolve(&CollectionRef::Alias("default".into()))
            .is_err()
    );
    assert_eq!(vault.counts().unwrap(), (1, 0));

    vault.lock();
    let info = vault.list_collections().unwrap();
    assert_eq!(info.len(), 1);
    assert!(info[0].label.is_none() && info[0].locked);
}

#[test]
fn changing_the_password_retires_the_old_one() {
    let (_dir, mut vault, code, _) = new_vault("passwd");
    vault.set_password(b"new", KdfParams::TESTING).unwrap();
    vault.lock();
    assert!(!unlock(
        &mut vault,
        Credential::Password(Secret::from("pw"))
    ));
    assert!(unlock(
        &mut vault,
        Credential::Password(Secret::from("new"))
    ));
    vault.lock();
    assert!(unlock(
        &mut vault,
        Credential::Recovery(Secret::from(code.as_str()))
    ));

    let material = vault.unlock_material().unwrap();
    let master = material
        .try_credential(&Credential::Password(Secret::from("new")))
        .unwrap();
    assert!(vault.is_master(&master));
    assert!(!vault.is_master(&Key::random()));
}

#[test]
fn a_lost_service_key_is_replaced_and_the_index_rebuilt() {
    let (dir, mut vault, _, default) = new_vault("reindex");
    let a = attrs(&[("k", "v")]);
    let id = vault
        .create_item(&default, "x", &a, &Secret::from("s"), "")
        .unwrap();
    drop(vault);

    fs::remove_file(dir.0.join("service.key")).unwrap();
    let mut vault = Vault::open(&dir.0).unwrap();
    assert!(
        vault.find(&a, None).unwrap().is_empty(),
        "old tags are useless"
    );
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
    assert_eq!(vault.find(&a, None).unwrap(), vec![(id, default)]);
}

#[test]
fn side_tables_authenticate_their_rows() {
    let (dir, vault, _, _) = new_vault("sealed");
    vault.sealed_put("policy", b"one").unwrap();
    vault.sealed_put("policy", b"two").unwrap();
    assert_eq!(&vault.sealed_get("policy").unwrap().unwrap()[..], b"two");
    assert!(vault.sealed_get("absent").unwrap().is_none());

    let (a, b) = (Id::random(), Id::random());
    vault.grant_put(&a, b"grant-a").unwrap();
    vault.grant_put(&b, b"grant-b").unwrap();
    assert_eq!(vault.grants_load().unwrap().len(), 2);

    // Copying one grant's ciphertext onto another id must not load.
    let raw = Connection::open(dir.0.join("store.db")).unwrap();
    let ct: Vec<u8> = raw
        .query_row("SELECT ct FROM grants WHERE id = ?1", [a.as_bytes()], |r| {
            r.get(0)
        })
        .unwrap();
    raw.execute(
        "UPDATE grants SET ct = ?1 WHERE id = ?2",
        rusqlite::params![ct, b.as_bytes()],
    )
    .unwrap();
    let loaded = vault.grants_load().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, a);
}

#[test]
fn a_store_takes_as_many_collections_as_it_has_memory_for_keys_and_no_more() {
    let (_dir, mut vault, _code, _default) = new_vault("full");
    let add = |vault: &mut Vault| vault.create_collection("More", MetadataMode::Private, None);
    // The default collection is the first.
    for _ in 1..MAX_COLLECTIONS {
        add(&mut vault).unwrap();
    }
    assert!(matches!(add(&mut vault), Err(Error::Invalid(_))));

    // All of their keys fit when the store is opened again, twice over
    // while the keys of before are still held.
    vault.lock();
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
    let last = vault.list_collections().unwrap().pop().unwrap();
    vault.delete_collection(&last.id).unwrap();
    add(&mut vault).unwrap();
    assert!(matches!(add(&mut vault), Err(Error::Invalid(_))));
}

#[test]
fn pam_records_are_seeded_on_unlock_and_bound_to_the_sealed_enrollment() {
    let (dir, mut vault, _, _) = new_vault("pam-keys");
    let records = KeyRecords {
        touch: true,
        keys: vec![KeyRecord {
            kind: Default::default(),
            slot: Id::random(),
            label: "test".into(),
            product: "test".into(),
            aaguid: vec![0; 16],
            credential: vec![1; 32],
            public_key: vec![2; 64],
            counter: 1,
            added: now(),
            last_used: None,
        }],
    };
    // Simulate a pre-upgrade vault with only the master-sealed records.
    vault
        .sealed_put(KEYS_SEALED, &encode(&records).unwrap())
        .unwrap();
    vault.lock();
    assert!(vault.pam_keys().unwrap().is_empty());
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
    vault.load_key_records().unwrap();
    let old = vault.db.meta_get(PAM_KEYS).unwrap().unwrap();
    drop(vault);
    let vault = Vault::open(&dir.0).unwrap();
    let mut keys = vault.pam_keys().unwrap();
    assert_eq!(keys.len(), 1);
    keys[0].counter = 4;
    vault.put_pam_keys(&keys).unwrap();
    assert_eq!(vault.state(), StoreState::Locked);
    drop(vault);
    let mut vault = Vault::open(&dir.0).unwrap();
    assert_eq!(vault.pam_keys().unwrap()[0].counter, 4);
    assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
    assert_eq!(vault.load_key_records().unwrap().keys[0].counter, 4);
    vault.put_key_records(&KeyRecords::default()).unwrap();
    vault.db.meta_set(PAM_KEYS, &old).unwrap();
    vault.lock();
    assert!(matches!(vault.pam_keys(), Err(Error::Corrupt(_))));
}
