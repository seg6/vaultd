//! Kills the core in the middle of its work, over and over, and looks at
//! what it left behind.
//!
//! The core is a real process: this test binary started again, running the
//! one test below that serves a store. The test proper talks to it the way
//! any client does, keeps its own account of what the store should hold,
//! and at a random moment kills it with SIGKILL. Then it starts the next
//! one on the same files and expects:
//!
//! * the store opens, unlocks and passes its own check;
//! * every change that was acknowledged is there;
//! * the change that was under way is there completely or not at all;
//! * every item still has the permission of the program that stored it,
//!   and no permission is left without its item.
//!
//! A handful of rounds run with the other tests. `VAULTD_CRASH_ROUNDS` asks
//! for more, and `VAULTD_CRASH_SEED` repeats a run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

/// Tells the test below that it is the core, and where its store is.
const CORE_DIR: &str = "VAULTD_CRASH_CORE_DIR";
const ROUNDS: &str = "VAULTD_CRASH_ROUNDS";
const SEED: &str = "VAULTD_CRASH_SEED";
const DEFAULT_ROUNDS: u64 = 40;
/// The longest a core is left to work before it is killed.
const LONGEST_LIFE_MS: u64 = 30;
const SEED_ITEMS: u8 = 12;
const PASSWORDS: [&str; 2] = ["pw", "another password"];

#[test]
#[ignore = "the core of the crash test, which starts it"]
fn the_core_that_gets_killed() {
    let Some(dir) = std::env::var_os(CORE_DIR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let core = Core::open(
        &dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: false,
            relayers: vec![std::env::current_exe().unwrap()],
            audit_keep: None,
            consent: Settings::default(),
        },
    )
    .unwrap();
    let listener = UnixListener::bind(dir.join("s")).unwrap();
    server::serve(listener, Arc::new(core)).unwrap();
}

/// xorshift64*: small, and the same on every run with the same seed.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn bytes(&mut self, most: u64) -> Vec<u8> {
        (0..self.below(most + 1))
            .map(|_| self.next() as u8)
            .collect()
    }
}

#[derive(Clone, PartialEq)]
struct Entry {
    /// The number the item is found by. Never used twice.
    number: u64,
    /// Goes up with every change, and is an attribute too.
    revision: u64,
    label: String,
    secret: Vec<u8>,
}

impl std::fmt::Debug for Entry {
    /// Short enough that two pictures of a store can be told apart by eye.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = &self.secret[..self.secret.len().min(4)];
        write!(
            out,
            "#{} rev {} ({} bytes, {shown:?})",
            self.number,
            self.revision,
            self.secret.len()
        )
    }
}

impl Entry {
    fn attrs(&self) -> Attrs {
        BTreeMap::from([
            ("number".to_owned(), self.number.to_string()),
            ("revision".to_owned(), self.revision.to_string()),
        ])
    }
}

/// What the store holds, as far as the test can tell from outside. The
/// test's own account and what it reads back are both one of these.
#[derive(Debug, Clone, PartialEq)]
struct Picture {
    /// The items in the default collection.
    items: BTreeMap<Id, Entry>,
    /// Whether the collection that comes and goes as a whole is there.
    seeded: bool,
    /// Whether the alias `spare` exists, and if it is on the default
    /// collection.
    spare: Option<bool>,
    /// Which of the two policies is in force.
    stricter: bool,
    /// The items some permission is for.
    permitted: BTreeSet<Id>,
}

#[derive(Debug, Clone)]
enum Change {
    Create(Entry),
    Update(Id, Entry),
    Delete(Id),
    /// Brings the seed collection back from its backup: one request that
    /// writes a collection, its items and a permission for each.
    Seed,
    /// Deletes the seed collection with everything in it.
    Unseed,
    Spare(Option<bool>),
    Policy(bool),
    Password(usize),
}

struct Rig {
    dir: PathBuf,
    random: Random,
    core: Option<Child>,
    /// What the store should hold, from the answers the core gave.
    account: Picture,
    /// Which of [`PASSWORDS`] opens the store.
    password: usize,
    /// The request that was not answered before the core died.
    under_way: Option<Change>,
    default: Id,
    seed: Id,
    /// The items of the seed collection and their secrets.
    seeds: BTreeMap<Id, Vec<u8>>,
    policies: [Policy; 2],
    numbers: u64,
    acknowledged: u64,
    interrupted: u64,
}

fn crashed(result: &Result<Reply, ClientError>) -> bool {
    match result {
        Ok(_) => false,
        Err(ClientError::Server(body)) => panic!("the core refused a request: {body:?}"),
        Err(_) => true,
    }
}

impl Rig {
    fn socket(&self) -> PathBuf {
        self.dir.join("s")
    }

    fn backup(&self) -> File {
        File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("seed.vaultd"))
            .unwrap()
    }

    /// Starts a core on the store and connects to it.
    fn start(&mut self) -> Client {
        let _ = std::fs::remove_file(self.socket());
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.dir.join("core.log"))
            .unwrap();
        let core = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_core_that_gets_killed", "--ignored"])
            .args(["--nocapture", "--test-threads=1"])
            .env(CORE_DIR, &self.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.core = Some(core);
        let started = Instant::now();
        loop {
            match Client::connect(&self.socket(), "crash-test") {
                Ok((client, _)) => return client,
                Err(err) if started.elapsed() > Duration::from_secs(20) => {
                    panic!("the core did not come up: {err}");
                }
                Err(_) => thread::sleep(Duration::from_millis(1)),
            }
        }
    }

    /// Kills the core after `after`, from another thread, while this one
    /// keeps it busy.
    fn kill_in(&mut self, after: Duration) -> thread::JoinHandle<()> {
        let pid = self.core.as_ref().unwrap().id() as libc::pid_t;
        thread::spawn(move || {
            thread::sleep(after);
            // SAFETY: the pid is a child of this process that has not been
            // waited for, so it cannot have been given to anything else.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        })
    }

    fn reap(&mut self) {
        if let Some(mut core) = self.core.take() {
            let _ = core.kill();
            let _ = core.wait();
        }
    }

    /// Unlocks, with whichever password a change that was under way left.
    fn unlock(&mut self, client: &mut Client) {
        let mut attempt = |password: usize| {
            client.call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from(PASSWORDS[password])),
            }))
        };
        match attempt(self.password) {
            Ok(_) => {
                if matches!(self.under_way, Some(Change::Password(_))) {
                    self.under_way = None;
                }
            }
            Err(ClientError::Server(body)) if body.code == ErrorCode::Denied => {
                let Some(Change::Password(new)) = self.under_way.take() else {
                    panic!("the password no longer opens the store: {body:?}");
                };
                attempt(new).expect("neither the old password nor the new one opens the store");
                self.password = new;
            }
            Err(err) => panic!("unlocking failed: {err}"),
        }
    }

    fn change(&self, client: &mut Client, change: &Change) -> Result<Reply, ClientError> {
        let secret = |entry: &Entry| Secret::new(entry.secret.clone());
        match change {
            Change::Create(entry) => client.call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Id(self.default),
                label: entry.label.clone(),
                attrs: entry.attrs(),
                secret: secret(entry),
                content_type: "application/octet-stream".into(),
                replace: false,
            })),
            Change::Update(id, entry) => client.call(Call::UpdateItem(UpdateItem {
                id: *id,
                label: Some(entry.label.clone()),
                attrs: Some(entry.attrs()),
                secret: Some(secret(entry)),
                content_type: None,
            })),
            Change::Delete(id) => client.call(Call::DeleteItem(ById { id: *id })),
            Change::Seed => client.call_with_fd(
                Call::Import(Import {
                    passphrase: Some(Secret::from("the passphrase of the seed")),
                    grants: true,
                }),
                Some(self.backup().as_fd()),
            ),
            Change::Unseed => client.call(Call::DeleteCollection(ById { id: self.seed })),
            Change::Spare(on_default) => client.call(Call::SetAlias(SetAlias {
                name: "spare".into(),
                collection: on_default.map(|default| match default {
                    true => self.default,
                    false => self.seed,
                }),
            })),
            Change::Policy(stricter) => client.call(Call::SetPolicy(SetPolicy {
                policy: self.policies[usize::from(*stricter)].clone(),
            })),
            Change::Password(new) => client.call(Call::SetPassword(SetPassword {
                password: Secret::from(PASSWORDS[*new]),
            })),
        }
    }

    /// Something to do next, given what the store holds.
    fn think(&mut self) -> Change {
        let random = &mut self.random;
        let pick = |random: &mut Random, items: &BTreeMap<Id, Entry>| {
            let index = random.below(items.len() as u64) as usize;
            items
                .iter()
                .nth(index)
                .map(|(id, entry)| (*id, entry.clone()))
        };
        loop {
            let entry = |random: &mut Random, number, revision| {
                let most = if random.below(8) == 0 { 60_000 } else { 200 };
                Entry {
                    number,
                    revision,
                    label: format!("item {number}, as changed {revision} times"),
                    secret: random.bytes(most),
                }
            };
            let items = &self.account.items;
            match random.below(100) {
                0..30 if items.len() < 40 => {
                    self.numbers += 1;
                    return Change::Create(entry(random, self.numbers, 0));
                }
                30..50 if !items.is_empty() => {
                    let (id, old) = pick(random, items).unwrap();
                    return Change::Update(id, entry(random, old.number, old.revision + 1));
                }
                50..65 if !items.is_empty() => {
                    return Change::Delete(pick(random, items).unwrap().0);
                }
                65..80 if !self.account.seeded => return Change::Seed,
                // Not while the alias is on it: deleting takes the alias
                // along, which is right and one more thing to keep track of.
                65..80 if self.account.spare != Some(false) => return Change::Unseed,
                80..88 => {
                    let to = match random.below(3) {
                        0 => None,
                        1 => Some(true),
                        _ if self.account.seeded => Some(false),
                        _ => continue,
                    };
                    if to != self.account.spare {
                        return Change::Spare(to);
                    }
                }
                88..95 => return Change::Policy(!self.account.stricter),
                95..100 => return Change::Password(1 - self.password),
                _ => {}
            }
        }
    }

    /// Enters an acknowledged change into the account.
    fn enter(&mut self, change: Change, reply: Option<&Reply>) {
        let account = &mut self.account;
        match change {
            Change::Create(entry) => {
                let Some(Reply::Item(item)) = reply else {
                    panic!("an item was created without an answer saying which");
                };
                account.permitted.insert(item.id);
                account.items.insert(item.id, entry);
            }
            Change::Update(id, entry) => {
                account.items.insert(id, entry);
            }
            Change::Delete(id) => {
                account.items.remove(&id);
                account.permitted.remove(&id);
            }
            Change::Seed => {
                account.seeded = true;
                account.permitted.extend(self.seeds.keys());
            }
            Change::Unseed => {
                account.seeded = false;
                account.permitted.retain(|id| !self.seeds.contains_key(id));
            }
            Change::Spare(to) => account.spare = to,
            Change::Policy(stricter) => account.stricter = stricter,
            Change::Password(new) => self.password = new,
        }
    }

    /// Reads the store back through a connection that has just unlocked it.
    fn look(&self, client: &mut Client) -> Picture {
        let Reply::Check(found) = client.call(Call::Check).unwrap() else {
            panic!("no check");
        };
        assert!(
            found.ok,
            "the store does not pass its check: {:?}",
            found.problems
        );

        let Reply::Collections(collections) = client.call(Call::ListCollections).unwrap() else {
            panic!("no collections");
        };
        let mut seeded = false;
        let mut spare = None;
        for collection in &collections {
            let default = collection.id == self.default;
            assert!(default || collection.id == self.seed, "{collection:?}");
            seeded |= !default;
            assert_eq!(
                collection.aliases.iter().any(|alias| alias == "default"),
                default
            );
            if collection.aliases.iter().any(|alias| alias == "spare") {
                assert_eq!(spare, None, "the alias is on two collections");
                spare = Some(default);
            }
        }
        assert!(collections.iter().any(|c| c.id == self.default));

        let list = |client: &mut Client, collection| {
            let listed = client.call(Call::ListItems(ListItems {
                collection: CollectionRef::Id(collection),
            }));
            let Reply::Items(items) = listed.unwrap() else {
                panic!("no items");
            };
            items
        };
        let read = |client: &mut Client, id| {
            let Reply::Secret(reply) = client.call(Call::GetSecret(ById { id })).unwrap() else {
                panic!("no secret");
            };
            reply.secret.expose().to_vec()
        };

        let mut items = BTreeMap::new();
        for item in list(client, self.default) {
            let about = item.meta.expect("readable with the password");
            let number = |name: &str| -> u64 { about.attrs[name].parse().unwrap() };
            // Found the way a program would look for it, too.
            let Reply::Items(found) = client
                .call(Call::Search(Search {
                    attrs: about.attrs.clone(),
                    collection: None,
                }))
                .unwrap()
            else {
                panic!("no search");
            };
            assert_eq!(
                found.iter().map(|found| found.id).collect::<Vec<_>>(),
                [item.id],
                "the search index and the item disagree"
            );
            let entry = Entry {
                number: number("number"),
                revision: number("revision"),
                label: about.label,
                secret: read(client, item.id),
            };
            items.insert(item.id, entry);
        }
        if seeded {
            let found: BTreeMap<Id, Vec<u8>> = list(client, self.seed)
                .into_iter()
                .map(|item| (item.id, read(client, item.id)))
                .collect();
            assert!(
                found == self.seeds,
                "the seed collection is there in part: {} of {} items",
                found.len(),
                self.seeds.len()
            );
        }

        let Reply::Grants(grants) = client.call(Call::ListGrants).unwrap() else {
            panic!("no grants");
        };
        let mut permitted = BTreeSet::new();
        for grant in &grants {
            assert_eq!(grant.origin, Origin::Creator, "{grant:?}");
            assert_eq!(grant.lifetime, Lifetime::Persistent, "{grant:?}");
            let ObjectMatch::Item(item) = grant.object else {
                panic!("a permission for a collection: {grant:?}");
            };
            assert!(permitted.insert(item), "two permissions for one item");
        }

        let Reply::Policy(policy) = client.call(Call::GetPolicy).unwrap() else {
            panic!("no policy");
        };
        let policy = format!("{policy:?}");
        let stricter = self
            .policies
            .iter()
            .position(|known| format!("{known:?}") == policy)
            .expect("a policy that was never set");

        Picture {
            items,
            seeded,
            spare,
            stricter: stricter == 1,
            permitted,
        }
    }

    /// Compares the store with the account, allowing for the one change
    /// that was under way when the core died.
    fn settle(&mut self, found: Picture) {
        if found == self.account {
            // It never happened, which is one of the two things allowed.
            self.under_way = None;
            return;
        }
        let Some(change) = self.under_way.take() else {
            panic!(
                "nothing was under way and the store changed\n found: {found:?}\n account: {:?}",
                self.account
            );
        };
        let created = match &change {
            // The core never said which id it gave the item.
            Change::Create(entry) => found
                .items
                .iter()
                .find(|(_, held)| held.number == entry.number)
                .map(|(id, _)| {
                    Reply::Item(ItemRef {
                        id: *id,
                        collection: self.default,
                        access: Access::Granted,
                        meta: None,
                    })
                }),
            _ => None,
        };
        if matches!(change, Change::Create(_)) && created.is_none() {
            panic!(
                "the store is neither as it was nor as {change:?} would leave it\n \
                 found: {found:?}\n account: {:?}",
                self.account
            );
        }
        let before = self.account.clone();
        self.enter(change.clone(), created.as_ref());
        assert!(
            found == self.account,
            "{change:?} was done in part\n found: {found:?}\n before: {before:?}\n after: {:?}",
            self.account
        );
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.reap();
        if thread::panicking() {
            eprintln!("the store is left in {}", self.dir.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn number_from(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|text| {
        text.parse()
            .unwrap_or_else(|_| panic!("{name} is not a number"))
    })
}

/// A new store with a seed collection that has been backed up and deleted.
fn rig(dir: &Path, seed: u64) -> Rig {
    let mut rig = Rig {
        dir: dir.to_owned(),
        random: Random(seed | 1),
        core: None,
        account: Picture {
            items: BTreeMap::new(),
            seeded: false,
            spare: None,
            stricter: false,
            permitted: BTreeSet::new(),
        },
        password: 0,
        under_way: None,
        default: Id::random(),
        seed: Id::random(),
        seeds: BTreeMap::new(),
        policies: [Policy { rules: Vec::new() }, Policy { rules: Vec::new() }],
        numbers: 0,
        acknowledged: 0,
        interrupted: 0,
    };
    let mut client = rig.start();
    let Reply::Init(init) = client
        .call(Call::Init(Init {
            password: Secret::from(PASSWORDS[0]),
        }))
        .unwrap()
    else {
        panic!("no store");
    };
    rig.default = init.default_collection;

    // The policy in force, and the same with one rule more in front of it.
    let Reply::Policy(policy) = client.call(Call::GetPolicy).unwrap() else {
        panic!("no policy");
    };
    let mut stricter = policy.clone();
    let mut rule = Rule {
        subject: SubjectRule::default(),
        object: ObjectRule::default(),
        op: Some(vec![Op::Delete]),
        channel: None,
        action: Action::Deny,
        level: None,
        max_lifetime: None,
        notify: false,
    };
    rule.object.collection = Some(vec!["a collection there is none of".into()]);
    stricter.rules.insert(0, rule);
    rig.policies = [policy, stricter];

    let Reply::Collection(seed) = client
        .call(Call::CreateCollection(CreateCollection {
            label: "Seed".into(),
            metadata: MetadataMode::Private,
            alias: None,
        }))
        .unwrap()
    else {
        panic!("no collection");
    };
    rig.seed = seed.id;
    for index in 0..SEED_ITEMS {
        let secret = rig.random.bytes(2000);
        let Reply::Item(item) = client
            .call(Call::CreateItem(CreateItem {
                collection: CollectionRef::Id(rig.seed),
                label: format!("seed {index}"),
                attrs: BTreeMap::from([("seed".to_owned(), index.to_string())]),
                secret: Secret::new(secret.clone()),
                content_type: "application/octet-stream".into(),
                replace: false,
            }))
            .unwrap()
        else {
            panic!("no item");
        };
        rig.seeds.insert(item.id, secret);
    }
    let export = Call::Export(Export {
        passphrase: Some(Secret::from("the passphrase of the seed")),
    });
    client
        .call_with_fd(export, Some(rig.backup().as_fd()))
        .unwrap();
    client
        .call(Call::DeleteCollection(ById { id: rig.seed }))
        .unwrap();
    rig.reap();
    rig
}

#[test]
fn a_core_killed_at_any_moment_leaves_a_whole_store() {
    let rounds = number_from(ROUNDS).unwrap_or(DEFAULT_ROUNDS);
    let seed = number_from(SEED).unwrap_or_else(|| {
        let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        since.unwrap().as_nanos() as u64
    });
    println!("{ROUNDS}={rounds} {SEED}={seed}");
    let dir = std::env::temp_dir().join(format!("vaultd-crash-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut rig = rig(&dir, seed);
    // For each kind of change: how often it was cut short, and how often
    // it turned out to have been done all the same.
    let mut cut_short = BTreeMap::<&str, (u64, u64)>::new();

    for round in 0..rounds {
        let password_before = rig.password;
        let was_under_way = rig.under_way.clone();
        let mut client = rig.start();
        rig.unlock(&mut client);
        let found = rig.look(&mut client);
        let before = rig.account.clone();
        rig.settle(found);
        if let Some(change) = was_under_way {
            let name = match change {
                Change::Create(_) => "create",
                Change::Update(..) => "update",
                Change::Delete(_) => "delete",
                Change::Seed => "import",
                Change::Unseed => "delete a collection",
                Change::Spare(_) => "alias",
                Change::Policy(_) => "policy",
                Change::Password(_) => "password",
            };
            let (times, done) = cut_short.entry(name).or_default();
            *times += 1;
            *done += u64::from(rig.account != before || rig.password != password_before);
        }

        // Every third core dies almost at once, the others a little later.
        let life = match round % 3 {
            0 => rig.random.below(3_000),
            _ => rig.random.below(LONGEST_LIFE_MS * 1_000),
        };
        let killer = rig.kill_in(Duration::from_micros(life));
        loop {
            let change = rig.think();
            let reply = rig.change(&mut client, &change);
            if crashed(&reply) {
                rig.under_way = Some(change);
                rig.interrupted += 1;
                break;
            }
            rig.enter(change, reply.as_ref().ok());
            rig.acknowledged += 1;
        }
        killer.join().unwrap();
        rig.reap();
    }

    // One last look, at what the last core left.
    let mut client = rig.start();
    rig.unlock(&mut client);
    let found = rig.look(&mut client);
    rig.settle(found);
    println!(
        "{} changes acknowledged, {} cut short (times, of which done): {cut_short:?}",
        rig.acknowledged, rig.interrupted
    );
    assert!(
        rig.acknowledged >= rounds / 2,
        "the cores did hardly any work"
    );
}
