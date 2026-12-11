//! The core as a user of its own, keeping another user's store (system
//! mode).
//!
//! What is tested here takes three users: the core's, the store's owner
//! and somebody else. Where a user namespace with spare ids can be had
//! (`unshare --map-auto`, which goes by `/etc/subuid`), the test makes one
//! and is root inside it. With `VAULTD_SYSTEM_TESTS=sudo` it asks `sudo`
//! instead, which is how it runs in CI. Otherwise it is not run.
//!
//! Each test starts this test program again, as root, and that one starts
//! the core and then itself once more as each of the users: the `stage`
//! test below is all three, told apart by `VAULTD_STAGE`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use vaultd_proto::frame;
use vaultd_proto::{
    AddGrant, AnswerConsent, Authenticate, ById, Call, Channel, Client, ClientError, CollectionRef,
    Confirm, ConsentState, ConsentWhat, CreateItem, Credential, ErrorCode, Export, Hello, Id,
    Import, Init, Lifetime, Mode, ObjectMatch, Ops, Outcome, PROTOCOL_VERSION, Policy, Reply,
    Request, RequestAccess, Response, Secret, SetPolicy, StartConsent, SubjectMatch,
    SubjectSummary, Unlock,
};

/// Three users nobody has: the core's, the store's owner, and another.
const CORE: u32 = 61001;
const OWNER: u32 = 61002;
const STRANGER: u32 = 61003;

const PASSWORD: &str = "correct horse";
const SECRET: &str = "hunter2";
const PATIENCE: Duration = Duration::from_secs(30);

// --- outside: the test as cargo runs it ----------------------------------------

/// How this machine lets the test be root, if it does.
fn root() -> Option<Vec<&'static str>> {
    if std::env::var_os("VAULTD_SYSTEM_TESTS").is_some_and(|how| how == "sudo") {
        return Some(vec!["sudo", "-n"]);
    }
    let namespace = ["unshare", "--map-auto", "--map-root-user"];
    let works = Command::new(namespace[0])
        .args(&namespace[1..])
        .args(["setpriv", "--reuid", &OWNER.to_string(), "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if works {
        return Some(namespace.to_vec());
    }
    let why = "not run: no user namespace with spare ids here, and no VAULTD_SYSTEM_TESTS=sudo";
    assert!(
        std::env::var_os("VAULTD_REQUIRE_SYSTEM").is_none(),
        "{why}, and VAULTD_REQUIRE_SYSTEM is set"
    );
    eprintln!("{why}");
    None
}

/// Runs the scene `name` as root, in a directory every user can get to.
fn play(name: &str) {
    let Some(root) = root() else {
        return;
    };
    // Not under the home directory, which other users cannot enter.
    let dir = PathBuf::from(format!("/tmp/vaultd-system-{name}-{}", Id::random()));
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_vaultd"), bin.join("vaultd")).unwrap();
    fs::copy(std::env::current_exe().unwrap(), bin.join("stage")).unwrap();
    for path in [&dir, &bin, &bin.join("vaultd"), &bin.join("stage")] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let output = Command::new(root[0])
        .args(&root[1..])
        .arg("env")
        .arg(format!("VAULTD_STAGE=root:{name}"))
        .arg(format!("VAULTD_STAGE_DIR={}", dir.display()))
        .arg(bin.join("stage"))
        .args(STAGE_ARGS)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "the scene failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_owner_cannot_reach_the_store_or_the_core() {
    play("boundary");
}

#[test]
fn the_store_works_for_its_owner_as_in_user_mode() {
    play("works");
}

#[test]
fn nobody_but_the_owner_is_answered() {
    play("strangers");
}

/// What `claims.rs` shows of a core that is the owner, of one that is
/// not: the core sees the owner's programs through other threads than
/// the ones that answer, and the connection has to be pinned through them.
#[test]
fn a_request_written_before_becoming_another_program_is_not_that_programs() {
    play("becomes");
}

#[test]
fn a_flatpak_app_of_the_owner_is_known_by_its_app_id() {
    play("sandboxed");
}

/// What a package puts on the core's binary. With a file capability the
/// kernel clears what the unit gave the process, unless the file names
/// the same capabilities as ones it may inherit. A binary marked with the
/// first half alone starts for a user and not for the system.
const MARKS: &str = "cap_ipc_lock=ep cap_setuid,cap_setgid=ei";

#[test]
fn the_core_starts_for_the_system_as_a_package_marks_it() {
    play("marked");
}

#[test]
fn every_package_marks_the_core_the_way_that_was_tried() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist");
    for file in [
        "install.sh",
        "arch/vaultd.install",
        "debian/vaultd.postinst",
        "fedora/vaultd.spec",
    ] {
        let text = fs::read_to_string(dist.join(file)).unwrap();
        assert!(text.contains(MARKS), "{file} does not set {MARKS}");
    }
}

// --- inside: the same program, as root and as each user ------------------------

const STAGE_ARGS: [&str; 5] = [
    "--exact",
    "stage",
    "--ignored",
    "--nocapture",
    "--test-threads=1",
];

/// Not a test of its own: what [`play`] starts, and what that starts.
#[test]
#[ignore = "started by the other tests"]
fn stage() {
    let Ok(stage) = std::env::var("VAULTD_STAGE") else {
        return;
    };
    let dir = PathBuf::from(std::env::var("VAULTD_STAGE_DIR").unwrap());
    match stage.as_str() {
        "root:boundary" => root_boundary(&dir),
        "root:works" => root_works(&dir),
        "root:strangers" => root_strangers(&dir),
        "root:marked" => root_marked(&dir),
        "root:becomes" => root_becomes(&dir),
        "owner:becomes" => owner_becomes(&dir),
        "owner:boundary" => owner_boundary(&dir),
        "owner:contrast" => owner_contrast(&dir),
        "owner:works" => owner_works(&dir),
        "owner:whoami" => owner_whoami(&dir),
        "owner:hello" => owner_hello(&dir),
        "owner:admin" => owner_admin(&dir),
        "root:sandboxed" => root_sandboxed(&dir),
        "sandboxed" => sandboxed(&dir),
        "stranger" => refused_at_the_door(&dir),
        other => panic!("no stage {other}"),
    }
}

fn setpriv(uid: u32) -> Command {
    let mut command = Command::new("setpriv");
    command
        .args(["--reuid", &uid.to_string()])
        .args(["--regid", &uid.to_string()])
        .arg("--clear-groups");
    command
}

/// A core that was started, and what it was given. Stopped and cleared
/// away when dropped: some of it is not the outer test's to remove.
struct Core {
    child: Child,
    socket: PathBuf,
    made: Vec<PathBuf>,
}

impl Core {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.socket.with_extension("log")).unwrap_or_default()
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for path in &self.made {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn directory(path: &Path, uid: u32, mode: u32) {
    fs::create_dir_all(path).unwrap();
    chown(path, Some(uid), Some(uid)).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn wait_for_socket(core: &mut Core) {
    let deadline = Instant::now() + PATIENCE;
    while !core.socket.exists() {
        let ended = core.child.try_wait().unwrap();
        assert!(
            ended.is_none() && Instant::now() < deadline,
            "the core did not come up ({ended:?}):\n{}",
            core.log()
        );
        sleep(Duration::from_millis(20));
    }
}

/// The core as [`CORE`], keeping the store of [`OWNER`], with the two
/// capabilities the unit gives it.
fn system_core(dir: &Path) -> Core {
    let (run, state) = (dir.join("run"), dir.join("state"));
    // The socket's directory is the core's here. On an installed system
    // it is root's and the service manager makes the socket. Either way
    // it is not the owner's.
    directory(&run, CORE, 0o755);
    directory(&state, CORE, 0o700);
    let socket = run.join(format!("{OWNER}.sock"));
    let log = File::create(socket.with_extension("log")).unwrap();
    let child = setpriv(CORE)
        .args([
            "--inh-caps=+setuid,+setgid",
            "--ambient-caps=+setuid,+setgid",
        ])
        .arg(dir.join("bin/vaultd"))
        .args(["--owner", &OWNER.to_string()])
        .args(["--owner-group", &OWNER.to_string()])
        .arg("--data-dir")
        .arg(&state)
        .arg("--socket")
        .arg(&socket)
        .arg("--journal-socket")
        .arg(dir.join("no-journal"))
        .arg("--no-prompter")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut core = Core {
        child,
        socket,
        made: vec![run, state],
    };
    wait_for_socket(&mut core);
    core
}

/// The core as the owner themself: user mode, for comparison.
fn user_core(dir: &Path) -> Core {
    let home = dir.join("home");
    directory(&home, OWNER, 0o700);
    let socket = home.join("core.sock");
    let log = File::create(socket.with_extension("log")).unwrap();
    let child = setpriv(OWNER)
        .arg(dir.join("bin/vaultd"))
        .arg("--data-dir")
        .arg(home.join("data"))
        .arg("--socket")
        .arg(&socket)
        .arg("--journal-socket")
        .arg(dir.join("no-journal"))
        .arg("--no-prompter")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut core = Core {
        child,
        socket,
        made: vec![home],
    };
    wait_for_socket(&mut core);
    core
}

/// Runs a stage of this program as `uid` against `core`.
fn as_user(uid: u32, stage: &str, dir: &Path, core: &Core) -> Output {
    setpriv(uid)
        .arg(dir.join("bin/stage"))
        .args(STAGE_ARGS)
        .env("VAULTD_STAGE", stage)
        .env("VAULTD_STAGE_DIR", dir)
        .env("VAULTD_STAGE_SOCKET", &core.socket)
        .env("VAULTD_STAGE_CORE", core.pid().to_string())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn passed(what: &str, output: &Output, core: &Core) {
    assert!(
        output.status.success(),
        "{what} failed:\n{}\n{}\nthe core said:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        core.log()
    );
}

/// One thread of a process, as `/proc` shows it to anyone.
#[derive(Debug)]
struct Thread {
    name: String,
    /// Real, effective, saved and file-system user.
    uids: Vec<u32>,
    gids: Vec<u32>,
    /// Inheritable, permitted, effective and ambient capabilities.
    capabilities: Vec<u64>,
    no_new_privs: bool,
}

fn threads(pid: u32) -> Vec<Thread> {
    let mut threads = Vec::new();
    for task in fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let status = fs::read_to_string(task.unwrap().path().join("status")).unwrap();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .unwrap_or_else(|| panic!("no {name} in {status}"))
                .trim()
                .to_owned()
        };
        let ids = |name: &str| {
            field(name)
                .split_whitespace()
                .map(|id| id.parse().unwrap())
                .collect()
        };
        threads.push(Thread {
            name: field("Name"),
            uids: ids("Uid"),
            gids: ids("Gid"),
            capabilities: ["CapInh", "CapPrm", "CapEff", "CapAmb"]
                .iter()
                .map(|set| u64::from_str_radix(&field(set), 16).unwrap())
                .collect(),
            no_new_privs: field("NoNewPrivs") == "1",
        });
    }
    threads
}

/// No thread of the core holds a capability or can gain one, and
/// only the reading threads have anything of the owner's.
fn powerless(core: &Core) {
    let threads = threads(core.pid());
    let mut readers = 0;
    for thread in &threads {
        assert_eq!(thread.capabilities, [0, 0, 0, 0], "{thread:?}");
        assert!(thread.no_new_privs, "{thread:?}");
        assert_eq!(thread.gids[..3], [CORE, CORE, CORE], "{thread:?}");
        if thread.name == "reader" {
            readers += 1;
            // The owner's effective user, to look into the owner's user
            // namespaces. The real and saved users, which say who may
            // signal or trace the thread, stay the core's.
            assert_eq!(thread.uids, [CORE, OWNER, CORE, OWNER], "{thread:?}");
            assert_eq!(thread.gids[3], OWNER, "{thread:?}");
        } else {
            assert_eq!(thread.uids, [CORE, CORE, CORE, CORE], "{thread:?}");
            assert_eq!(thread.gids[3], CORE, "{thread:?}");
        }
    }
    assert_eq!(readers, 4, "{threads:?}");
    assert!(threads.len() > readers, "{threads:?}");
}

fn root_boundary(dir: &Path) {
    let core = system_core(dir);
    powerless(&core);
    passed(
        "what the owner tried",
        &as_user(OWNER, "owner:boundary", dir, &core),
        &core,
    );
    // Still so after it has served requests, on the threads made since.
    powerless(&core);
    drop(core);

    // The same tries get somewhere when the core is the owner's own
    // process, which is what the other mode is for.
    let core = user_core(dir);
    passed(
        "what the owner can do in user mode",
        &as_user(OWNER, "owner:contrast", dir, &core),
        &core,
    );
}

fn root_marked(dir: &Path) {
    let marked = Command::new("setcap")
        .arg(MARKS)
        .arg(dir.join("bin/vaultd"))
        .status()
        .is_ok_and(|status| status.success());
    if !marked {
        let why = "not run: setcap is not here, or does not work on this file system";
        assert!(
            std::env::var_os("VAULTD_REQUIRE_SYSTEM").is_none(),
            "{why}, and VAULTD_REQUIRE_SYSTEM is set"
        );
        eprintln!("{why}");
        return;
    }
    let core = system_core(dir);
    powerless(&core);
    passed(
        "what the owner asked",
        &as_user(OWNER, "owner:hello", dir, &core),
        &core,
    );
}

fn root_works(dir: &Path) {
    // Somewhere of the owner's that the core's user cannot enter.
    let private = dir.join("private");
    directory(&private, OWNER, 0o700);
    let _tidy = Tidy(private.clone());

    let core = system_core(dir);
    passed(
        "the owner's use of the store",
        &as_user(OWNER, "owner:works", dir, &core),
        &core,
    );
    root_admin(dir, &core);
    passed(
        "the owner at root's socket",
        &as_user(OWNER, "owner:admin", dir, &core),
        &core,
    );
    passed("whoami", &as_user(OWNER, "owner:whoami", dir, &core), &core);
    let system = fs::read_to_string(private.join("whoami")).unwrap();
    drop(core);

    let core = user_core(dir);
    passed("whoami", &as_user(OWNER, "owner:whoami", dir, &core), &core);
    let user = fs::read_to_string(private.join("whoami")).unwrap();
    assert_eq!(system, user, "a program is another in system mode");
    assert!(system.contains(&OWNER.to_string()), "{system}");
}

fn root_becomes(dir: &Path) {
    let core = system_core(dir);
    passed(
        "a process that became another program",
        &as_user(OWNER, "owner:becomes", dir, &core),
        &core,
    );
}

struct Tidy(PathBuf);

impl Drop for Tidy {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn root_strangers(dir: &Path) {
    let core = system_core(dir);
    passed(
        "the stranger's visit",
        &as_user(STRANGER, "stranger", dir, &core),
        &core,
    );
    // Root is not the owner either.
    assert!(Client::connect(&core.socket, "root").is_err());
    // The owner is, and is still answered after those two.
    let private = dir.join("private");
    directory(&private, OWNER, 0o700);
    let _tidy = Tidy(private);
    passed("whoami", &as_user(OWNER, "owner:whoami", dir, &core), &core);

    // What the core refuses to be started as.
    let refused = |uid: u32, capabilities: bool, owner: u32, why: &str| {
        let state = dir.join("state-2");
        directory(&state, uid, 0o700);
        let mut command = setpriv(uid);
        if capabilities {
            command.args([
                "--inh-caps=+setuid,+setgid",
                "--ambient-caps=+setuid,+setgid",
            ]);
        }
        let output = command
            .arg(dir.join("bin/vaultd"))
            .args(["--owner", &owner.to_string()])
            .args(["--owner-group", &owner.to_string()])
            .arg("--data-dir")
            .arg(&state)
            .arg("--socket")
            .arg(state.join("sock"))
            .arg("--no-prompter")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = fs::remove_dir_all(&state);
        assert!(!output.status.success(), "started: {said}");
        assert!(said.contains(why), "{said}");
    };
    // Without the capabilities there is no reading as the owner, and a
    // core that cannot tell callers apart does not start.
    refused(CORE, false, OWNER, "CAP_SETUID");
    refused(CORE, true, 0, "root");
    refused(CORE, true, CORE, "user mode");
    refused(0, true, OWNER, "running as root");
}

/// A program of the owner's in a sandbox as Flatpak makes one: a user
/// and mount namespace of its own, with the metadata file at the root it
/// sees. The core's readers are not in that namespace, nor its owner.
fn root_sandboxed(dir: &Path) {
    let core = system_core(dir);
    let root = dir.join("sandbox");
    directory(&root, OWNER, 0o755);
    let _tidy = Tidy(root.clone());
    let script = format!(
        "set -e; r={root}; mount -t tmpfs none $r; \
         printf '[Application]\\nname=org.example.Sandboxed\\n' > $r/.flatpak-info; \
         mkdir -p $r/usr $r/proc $r{dir}; \
         mount --rbind /usr $r/usr; mount --rbind /proc $r/proc; mount --rbind {dir} $r{dir}; \
         for l in bin lib lib64; do [ -e /$l ] && ln -s usr/$l $r/$l; done; \
         exec chroot $r {stage} {args}",
        root = root.display(),
        dir = dir.display(),
        stage = dir.join("bin/stage").display(),
        args = STAGE_ARGS.join(" "),
    );
    let output = setpriv(OWNER)
        .args([
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
        ])
        .arg(script)
        .env("VAULTD_STAGE", "sandboxed")
        .env("VAULTD_STAGE_DIR", dir)
        .env("VAULTD_STAGE_SOCKET", &core.socket)
        .env("VAULTD_STAGE_CORE", core.pid().to_string())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    passed("the sandboxed program", &output, &core);
}

// --- the users -----------------------------------------------------------------

/// Inside the sandbox of [`root_sandboxed`]: the core names it by its app.
fn sandboxed(_dir: &Path) {
    let me = whoami(&mut connect());
    assert_eq!(me.class, vaultd_proto::Class::Sandboxed, "{me:?}");
    assert_eq!(
        me.app_id.as_deref(),
        Some("org.example.Sandboxed"),
        "{me:?}"
    );
}

fn socket() -> PathBuf {
    PathBuf::from(std::env::var("VAULTD_STAGE_SOCKET").unwrap())
}

fn core_pid() -> libc::pid_t {
    std::env::var("VAULTD_STAGE_CORE").unwrap().parse().unwrap()
}

fn connect() -> Client {
    Client::connect(&socket(), "stage").unwrap().0
}

fn whoami(client: &mut Client) -> SubjectSummary {
    match client.call(Call::Whoami).unwrap() {
        Reply::Whoami(me) => me,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn init(client: &mut Client) {
    let reply = client
        .call(Call::Init(Init {
            password: Secret::from(PASSWORD),
        }))
        .unwrap();
    assert!(matches!(reply, Reply::Init(_)), "{reply:?}");
}

fn add(client: &mut Client, label: &str) -> Id {
    let reply = client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: label.into(),
            attrs: BTreeMap::from([("service".to_owned(), label.to_owned())]),
            secret: Secret::from(SECRET),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap();
    match reply {
        Reply::Item(item) => item.id,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn read(client: &mut Client, id: Id) -> Result<String, ErrorCode> {
    match client.call(Call::GetSecret(ById { id })) {
        Ok(Reply::Secret(reply)) => Ok(String::from_utf8(reply.secret.expose().to_vec()).unwrap()),
        Ok(other) => panic!("unexpected reply: {other:?}"),
        Err(ClientError::Server(body)) => Err(body.code),
        Err(other) => panic!("transport failed: {other}"),
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Whether nothing can be read from `path`: it does not open, or opens
/// and gives nothing.
fn closed(path: &str) -> bool {
    let Ok(mut file) = File::open(path) else {
        return true;
    };
    let mut start = [0u8; 16];
    !matches!(file.read(&mut start), Ok(n) if n > 0)
}

/// As the owner: everything a program of theirs might try on the
/// store's files and on the core's process.
fn owner_boundary(dir: &Path) {
    let mut client = connect();
    let me = whoami(&mut client);
    assert_eq!((me.uid, me.pid), (OWNER, std::process::id()));
    init(&mut client);
    let item = add(&mut client, "mail");

    // The files.
    let state = dir.join("state");
    let denied = |err: std::io::Error| err.kind() == std::io::ErrorKind::PermissionDenied;
    assert!(fs::read_dir(&state).is_err_and(denied));
    for file in ["store.db", "store.db-wal", "service.key"] {
        assert!(File::open(state.join(file)).is_err_and(denied), "{file}");
        assert!(
            fs::remove_file(state.join(file)).is_err_and(denied),
            "{file}"
        );
    }
    assert!(File::create(state.join("store.db")).is_err_and(denied));
    assert!(fs::write(state.join("new"), b"").is_err_and(denied));
    assert!(fs::rename(&state, dir.join("state-moved")).is_err());

    // The place clients look for the core in.
    let socket = socket();
    assert!(fs::remove_file(&socket).is_err_and(denied));
    assert!(fs::rename(&socket, socket.with_extension("old")).is_err_and(denied));
    assert!(UnixListener::bind(socket.with_extension("mine")).is_err_and(denied));

    // The process.
    let pid = core_pid();
    let proc_ = |file: &str| format!("/proc/{pid}/{file}");
    for file in ["environ", "mem", "maps", "smaps", "stack", "auxv", "io"] {
        assert!(closed(&proc_(file)), "{file} can be read");
    }
    for link in ["exe", "cwd", "root"] {
        assert!(fs::read_link(proc_(link)).is_err_and(denied), "{link}");
    }
    assert!(fs::read_dir(proc_("fd")).is_err_and(denied));
    assert!(fs::read_dir(proc_("fdinfo")).is_err_and(denied));
    // SAFETY: system calls on a process id, with no memory handed over
    // but two buffers of this function's that outlive the call.
    unsafe {
        // Every thread, the readers with the owner's effective user too.
        let mut tasks = Vec::new();
        for task in fs::read_dir(proc_("task")).unwrap() {
            let tid: libc::pid_t = task.unwrap().file_name().to_str().unwrap().parse().unwrap();
            tasks.push(tid);
        }
        assert!(tasks.len() > 4, "{tasks:?}");
        for tid in tasks {
            for signal in [0, libc::SIGSTOP, libc::SIGTERM, libc::SIGKILL] {
                assert_eq!(
                    libc::kill(tid, signal),
                    -1,
                    "signal {signal} was sent to {tid}"
                );
                assert_eq!(errno(), libc::EPERM);
            }
        }
        for request in [libc::PTRACE_ATTACH, libc::PTRACE_SEIZE] {
            let none = std::ptr::null_mut::<libc::c_void>();
            assert_eq!(libc::ptrace(request, pid, none, none), -1, "traced");
            assert_eq!(errno(), libc::EPERM);
        }
        let mut here = [0u8; 8];
        let local = libc::iovec {
            iov_base: here.as_mut_ptr().cast(),
            iov_len: here.len(),
        };
        // Any address will do: who may read is settled before where.
        let remote = libc::iovec {
            iov_base: here.as_mut_ptr().cast(),
            iov_len: here.len(),
        };
        assert_eq!(libc::process_vm_readv(pid, &local, 1, &remote, 1, 0), -1);
        assert_eq!(errno(), libc::EPERM);
        // A descriptor for the process can be had by anyone. It gives
        // none of the process's own descriptors away.
        let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        assert!(pidfd >= 0);
        assert_eq!(libc::syscall(libc::SYS_pidfd_getfd, pidfd, 0, 0), -1);
        assert_eq!(errno(), libc::EPERM);
        libc::close(pidfd as libc::c_int);
    }

    // And after all that the store is as it was.
    assert_eq!(read(&mut client, item).unwrap(), SECRET);
}

/// The other side of [`owner_boundary`]: with the core as the owner's own
/// process, the files are the owner's and so is the process.
fn owner_contrast(dir: &Path) {
    let (mut client, hello) = Client::connect(&socket(), "stage").unwrap();
    assert_eq!(hello.mode, Mode::User);
    init(&mut client);
    add(&mut client, "mail");
    let data = dir.join("home/data");
    let copy = fs::read(data.join("store.db")).unwrap();
    assert!(!copy.is_empty());
    fs::read(data.join("service.key")).unwrap();
    fs::write(data.join("new"), b"").unwrap();
    // SAFETY: a signal that does nothing, to a process id.
    assert_eq!(unsafe { libc::kill(core_pid(), 0) }, 0);
}

/// What a program does with the store, done by a program of the
/// owner's.
fn owner_works(dir: &Path) {
    let (mut client, hello) = Client::connect(&socket(), "stage").unwrap();
    assert_eq!(hello.mode, Mode::System);
    init(&mut client);
    match client.call(Call::Status).unwrap() {
        Reply::Status(status) => assert_eq!(status.mode, Mode::System),
        other => panic!("{other:?}"),
    }
    let item = add(&mut client, "mail");
    assert_eq!(read(&mut client, item).unwrap(), SECRET);

    // Locked and opened again.
    client.call(Call::Lock).unwrap();
    assert_eq!(read(&mut client, item), Err(ErrorCode::Locked));
    client
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from(PASSWORD)),
        }))
        .unwrap();
    assert_eq!(read(&mut client, item).unwrap(), SECRET);

    // What leaves lasting access behind is root's to do here. The
    // password, which is all a look-alike of the prompt would get, does
    // not make a permission that stands, change the policy or take a
    // copy of the store.
    let program = dir.join("private/program");
    fs::copy("/bin/true", &program).unwrap();
    let denied = |result: Result<Reply, ClientError>| match result {
        Err(ClientError::Server(body)) => {
            assert_eq!(body.code, ErrorCode::Denied, "{body:?}");
            assert!(body.msg.contains("root"), "{}", body.msg);
        }
        other => panic!("not refused: {other:?}"),
    };
    denied(client.call(Call::AddGrant(AddGrant {
        exe: program.display().to_string(),
        object: ObjectMatch::Item(item),
        ops: Ops::READ,
    })));
    denied(client.call(Call::SetPolicy(SetPolicy {
        policy: Policy { rules: Vec::new() },
    })));
    let backup = File::create(dir.join("private/refused")).unwrap();
    denied(client.call_with_fd(
        Call::Export(Export { passphrase: None }),
        Some(backup.as_fd()),
    ));
    let grants = |client: &mut Client| match client.call(Call::ListGrants).unwrap() {
        Reply::Grants(grants) => grants,
        other => panic!("unexpected reply: {other:?}"),
    };
    fs::write(dir.join("private/item"), item.to_string()).unwrap();

    // Asked for, and answered from a terminal with the password. The
    // program is looked at again when the answer comes.
    for grant in grants(&mut client) {
        client
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
    // On a connection that has not just shown the password.
    let mut asker = connect();
    assert_eq!(read(&mut asker, item), Err(ErrorCode::NeedsConsent));
    let ticket = match asker
        .call(Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(RequestAccess {
                items: vec![item],
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            }),
            display: BTreeMap::new(),
        }))
        .unwrap()
    {
        Reply::Consent(ticket) => ticket,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert_eq!(ticket.state, ConsentState::Pending);
    assert_eq!(ticket.subject.uid, OWNER);
    let mut terminal = connect();
    terminal
        .call(Call::AnswerConsent(AnswerConsent {
            key: None,
            id: ticket.id,
            password: Some(Secret::from(PASSWORD)),
            lifetime: Some(Lifetime::Persistent),
        }))
        .unwrap();
    let done = asker
        .wait_consent(&ticket.id, Some(PATIENCE))
        .unwrap()
        .expect("an answer");
    assert_eq!(done.state, ConsentState::Granted);
    // Asked for good and answered for good, with the password alone:
    // what is given ends when the store locks.
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    assert_eq!(read(&mut asker, item).unwrap(), SECRET);
}

/// As the owner: a process says hello, writes its requests as the program
/// it is and becomes another before the core gets to the last of them.
/// The core has to end the connection there. It sees what the process
/// runs only as the owner does, and has to have looked that way when it
/// greeted it, or the program it noted is none, before and after.
fn owner_becomes(_dir: &Path) {
    let mut client = connect();
    init(&mut client);
    // Something long to answer with, so that the core is still sending
    // when the process becomes the other program. This program stored
    // it, and so may read it.
    let reply = client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: "filler".into(),
            attrs: BTreeMap::from([("service".to_owned(), "filler".to_owned())]),
            secret: Secret::from("x".repeat(900 * 1024).as_str()),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap();
    let Reply::Item(long) = reply else {
        panic!("unexpected reply: {reply:?}");
    };

    let (ours, theirs) = UnixStream::pair().unwrap();
    let path = socket().as_os_str().as_bytes().to_vec();
    let hello = frame::encode(&Request {
        id: 1,
        call: Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "becomes".into(),
        }),
    })
    .unwrap();
    let mut command = Command::new("/usr/bin/sleep");
    command.arg("30").stdout(Stdio::null());
    // SAFETY: between fork and exec the child makes system calls, and
    // allocates, which the C library allows a forked child.
    unsafe {
        command.pre_exec(move || {
            let mut address: libc::sockaddr_un = std::mem::zeroed();
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in address.sun_path.iter_mut().zip(&path) {
                *to = *from as libc::c_char;
            }
            let sock = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let connected = libc::connect(
                sock,
                (&raw const address).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            );
            if sock < 0 || connected != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let sock = BorrowedFd::borrow_raw(sock);
            frame::send(theirs.as_fd(), b"", Some(sock))?;
            frame::send(sock, &hello, None)?;
            for _ in 0..3 {
                let request = frame::recv(theirs.as_fd())?
                    .ok_or_else(|| std::io::Error::other("no request to write"))?;
                frame::send(sock, &request.payload, None)?;
            }
            Ok(())
        });
    }
    // Starting it returns once it has become the program, which it does
    // after it was sent its requests.
    let child = std::thread::spawn(move || command.spawn().unwrap());
    let handed = frame::recv(ours.as_fd()).unwrap().unwrap();
    let connection = UnixStream::from(handed.fd.unwrap());
    let answer = |what: &str| -> Option<Response> {
        let frame = frame::recv_reply(connection.as_fd()).unwrap()?;
        Some(frame::decode(&frame.payload).unwrap_or_else(|err| panic!("{what}: {err}")))
    };
    let Some(Response {
        outcome: Outcome::Ok(Reply::Hello(hello)),
        ..
    }) = answer("hello")
    else {
        panic!("no hello");
    };
    let calls = [
        Call::Confirm(Confirm { token: hello.token }),
        Call::GetSecret(ById { id: long.id }),
        Call::Whoami,
    ];
    for (number, call) in calls.into_iter().enumerate() {
        let request = frame::encode(&Request {
            id: number as u64 + 2,
            call,
        })
        .unwrap();
        frame::send(ours.as_fd(), &request, None).unwrap();
    }
    // It is the other program from here on.
    let mut child = child.join().unwrap();
    assert_eq!(
        fs::read_link(format!("/proc/{}/exe", child.id())).unwrap(),
        Path::new("/usr/bin/sleep")
    );

    let mut ended = false;
    while let Some(response) = answer("an answer") {
        if response.id == 4 || response.id == 0 {
            match response.outcome {
                Outcome::Ok(reply) => panic!("answered as the other program: {reply:?}"),
                // Where it ends depends on how far the core had read
                // when the program changed: at the greeting that was
                // not confirmed by the one greeted, or at the request.
                Outcome::Err(body) => {
                    assert_eq!(body.code, ErrorCode::Denied, "{body:?}");
                    assert!(body.msg.contains("program"), "{}", body.msg);
                }
            }
            ended = true;
            break;
        }
    }
    assert!(ended, "the connection closed without a word");
    child.kill().unwrap();
    child.wait().unwrap();
}

/// What root does for the owner, on the socket that answers root.
fn root_admin(dir: &Path, core: &Core) {
    let admin = vaultd_proto::admin_socket_beside(&core.socket);
    let (mut client, hello) = Client::connect(&admin, "root").unwrap();
    assert_eq!(hello.mode, Mode::System);
    let item: Id = fs::read_to_string(dir.join("private/item"))
        .unwrap()
        .parse()
        .unwrap();
    // Root is not let off the password.
    let add = || {
        Call::AddGrant(AddGrant {
            exe: dir.join("private/program").display().to_string(),
            object: ObjectMatch::Item(item),
            ops: Ops::READ,
        })
    };
    match client.call(add()) {
        Err(ClientError::Server(body)) => assert_eq!(body.code, ErrorCode::NeedsConsent),
        other => panic!("without the password: {other:?}"),
    }
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from(PASSWORD),
        }))
        .unwrap();

    // Permission for a program named by its file, in a directory the
    // core's user cannot enter: it is found and read as the owner would.
    client.call(add()).unwrap();
    let exe = dir.join("private/program").display().to_string();
    let grants = match client.call(Call::ListGrants).unwrap() {
        Reply::Grants(grants) => grants,
        other => panic!("unexpected reply: {other:?}"),
    };
    assert!(grants.iter().any(|grant| matches!(
        &grant.subject,
        SubjectMatch::Digest { exe: named, .. } if *named == exe
    )));
    match client.call(Call::GetPolicy).unwrap() {
        Reply::Policy(policy) => {
            client.call(Call::SetPolicy(SetPolicy { policy })).unwrap();
        }
        other => panic!("unexpected reply: {other:?}"),
    }

    // A backup, written by the core into a file it was handed, and read
    // back from it.
    let path = dir.join("private/backup");
    let backup = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let export = Call::Export(Export {
        passphrase: Some(Secret::from("elsewhere")),
    });
    match client.call_with_fd(export, Some(backup.as_fd())).unwrap() {
        Reply::Exported(exported) => assert_eq!(exported.items, 1),
        other => panic!("unexpected reply: {other:?}"),
    }
    assert!(fs::metadata(&path).unwrap().len() > 0);
    client.call(Call::DeleteItem(ById { id: item })).unwrap();
    let import = Call::Import(Import {
        passphrase: Some(Secret::from("elsewhere")),
        grants: false,
    });
    let backup = File::open(&path).unwrap();
    client.call_with_fd(import, Some(backup.as_fd())).unwrap();
    client.call(Call::GetItem(ById { id: item })).unwrap();
}

/// The socket that answers root does not answer the owner, past telling
/// them that it is root's.
fn owner_admin(_dir: &Path) {
    let admin = vaultd_proto::admin_socket_beside(&socket());
    match Client::connect(&admin, "owner") {
        Err(ClientError::Server(body)) => {
            assert_eq!(body.code, ErrorCode::Denied);
            assert!(body.msg.contains("sudo"), "{body:?}");
        }
        Err(other) => panic!("turned away without a word: {other}"),
        Ok((_, hello)) => panic!("let in: {hello:?}"),
    }
}

/// Writes down what the core takes this program for, less what differs
/// from one process to the next.
fn owner_whoami(dir: &Path) {
    let me = whoami(&mut connect());
    assert_eq!(me.pid, std::process::id());
    let said = format!(
        "{:?} {:?} {} {:?} {:?} {} {:?} {:?}\n",
        me.class, me.package, me.exe, me.sha256, me.app_id, me.uid, me.unit, me.flags
    );
    let own = std::env::current_exe().unwrap();
    assert!(said.contains(own.to_str().unwrap()), "{said}");
    assert!(me.sha256.is_some(), "{said}");
    fs::write(dir.join("private/whoami"), said).unwrap();
}

/// The core sees who this is, which takes a thread that reads as the
/// owner does.
fn owner_hello(_dir: &Path) {
    let me = whoami(&mut connect());
    assert_eq!(me.pid, std::process::id());
    assert!(me.sha256.is_some(), "{me:?}");
}

/// A user who is not the owner gets no word out of the core.
fn refused_at_the_door(_dir: &Path) {
    match Client::connect(&socket(), "stranger") {
        Err(ClientError::Server(body)) => panic!("answered: {body:?}"),
        Err(_) => {}
        Ok((_, hello)) => panic!("let in: {hello:?}"),
    }
}
