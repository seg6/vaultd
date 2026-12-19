use std::os::fd::AsFd;
use std::process::{Command, Stdio};

use super::*;

/// Waits until a child that was just started runs its own program. For
/// a moment after `spawn` returns, the kernel can still show the image
/// the child was started from, which is this test.
fn settled(child: &std::process::Child) {
    let own = std::fs::read_link("/proc/self/exe").unwrap();
    let exe = format!("/proc/{}/exe", child.id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read_link(&exe).is_ok_and(|exe| exe == own) {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // The new program's mappings come a moment after its name: until
    // then the list is empty, which reads as one that cannot be read.
    let maps = format!("/proc/{}/maps", child.id());
    let mapped = |exe: &Path| {
        std::fs::read(&maps).is_ok_and(|maps| {
            let exe = exe.as_os_str().as_bytes();
            maps.windows(exe.len()).any(|part| part == exe)
        })
    };
    while !std::fs::read_link(&exe).is_ok_and(|exe| mapped(&exe)) {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never mapped its program"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[test]
fn this_test_binary_is_a_user_binary() {
    let inspector = Inspector::default();
    let pidfd = pidfd_open(std::process::id()).unwrap();
    let me = inspector.inspect(pidfd.as_fd());

    assert_eq!(me.pid, std::process::id());
    // SAFETY: getuid has no preconditions.
    assert_eq!(me.uid, unsafe { libc::getuid() });
    assert_ne!(me.instance, 0);
    assert_eq!(me.exe, std::env::current_exe().unwrap().to_string_lossy());
    assert_eq!(me.class, Class::UserBinary, "flags: {:?}", me.flags);
    assert!(me.sha256.is_some());
    assert!(matches!(me.matcher(), SubjectMatch::Digest { .. }));
    assert_eq!(me.max_lifetime(), Lifetime::Persistent);
    assert!(!me.ancestry.is_empty());

    // The same process inspected twice is the same instance.
    let again = inspector.inspect(pidfd.as_fd());
    assert_eq!(again.instance, me.instance);
    assert!(again.matches(&me.matcher()));
    assert!(again.matches(&SubjectMatch::Instance(me.instance)));
}

#[test]
fn a_system_binary_has_a_root_owned_chain_and_then_exits() {
    let inspector = Inspector::default();
    let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
    settled(&child);
    let pidfd = pidfd_open(child.id()).unwrap();

    let sleep = inspector.inspect(pidfd.as_fd());
    // A link on Ubuntu, to its own build of the Rust coreutils.
    let file = std::fs::canonicalize("/usr/bin/sleep").unwrap();
    assert_eq!(Path::new(&sleep.exe), file);
    assert!(
        matches!(sleep.class, Class::Package | Class::System),
        "class {:?}, flags {:?}",
        sleep.class,
        sleep.flags
    );
    assert_eq!(sleep.max_lifetime(), Lifetime::Persistent);

    child.kill().unwrap();
    child.wait().unwrap();
    let gone = inspector.inspect(pidfd.as_fd());
    assert_eq!(gone.class, Class::Opaque);
    assert_eq!(gone.instance, sleep.instance);
    assert_eq!(gone.max_lifetime(), Lifetime::Once);
}

#[test]
fn a_kernel_without_the_info_call_gives_the_same_answers() {
    assert!(kernel_tells_processes_apart());
    let inspector = Inspector::default();
    let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
    settled(&child);
    for pid in [std::process::id(), child.id()] {
        let pidfd = pidfd_open(pid).unwrap();
        assert_eq!(pidfd_pid(pidfd.as_fd()).unwrap(), pid);
        let new = inspector.inspect_as(pidfd.as_fd(), true);
        let old = inspector.inspect_as(pidfd.as_fd(), false);
        assert_eq!(
            (
                old.pid,
                old.uid,
                old.instance,
                &old.exe,
                old.class,
                &old.flags
            ),
            (
                new.pid,
                new.uid,
                new.instance,
                &new.exe,
                new.class,
                &new.flags
            )
        );
        // SAFETY: getuid has no preconditions.
        assert_eq!(old.uid, unsafe { libc::getuid() });
        assert!(old.flags.is_empty(), "{:?}", old.flags);
    }

    // A process that is gone is nobody, whichever way it is asked.
    let pidfd = pidfd_open(child.id()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(pidfd_pid(pidfd.as_fd()).is_err());
    let gone = inspector.inspect_as(pidfd.as_fd(), false);
    assert_eq!(gone.class, Class::Opaque);
    assert_eq!(gone.uid, u32::MAX);
    assert_eq!(gone.flags, ["no-pidfd-info"]);

    // Something that is not a pidfd names nobody either.
    let file = File::open("/proc/self/status").unwrap();
    assert!(pidfd_pid(file.as_fd()).is_err());
    assert_eq!(
        status_field("Name:\tx\nUid:\t1000\t1001\t1002\t1003\n", "Uid"),
        Some(1000)
    );
}

#[test]
fn a_snap_is_known_by_the_unit_snapd_runs_it_in() {
    let uuid = "c4b2b3f1-52f0-4f5e-9d3a-0a1b2c3d4e5f";
    for (unit, snap) in [
        (
            format!("snap.firefox.firefox-{uuid}.scope"),
            Some("firefox"),
        ),
        (
            format!("snap.firefox.firefox.{uuid}.scope"),
            Some("firefox"),
        ),
        (format!("snap.code.url-handler-{uuid}.scope"), Some("code")),
        (
            format!("snap.firefox_work.firefox-{uuid}.scope"),
            Some("firefox_work"),
        ),
        (format!("snap.lxd.hook.configure-{uuid}.scope"), Some("lxd")),
        ("snap.lxd.daemon.service".to_owned(), Some("lxd")),
        ("snap.go-1-22.Go.service".to_owned(), Some("go-1-22")),
        // Not snapd's units, or not names snapd gives.
        ("firefox.service".to_owned(), None),
        ("app-firefox-1234.scope".to_owned(), None),
        ("snap.firefox.firefox.slice".to_owned(), None),
        ("snap.firefox.scope".to_owned(), None),
        ("snap..firefox.service".to_owned(), None),
        ("snap.Firefox.firefox.service".to_owned(), None),
        ("snap.f.firefox.service".to_owned(), None),
        ("snap.123.firefox.service".to_owned(), None),
        ("snap.fire--fox.firefox.service".to_owned(), None),
        ("snap.-firefox.firefox.service".to_owned(), None),
        ("snap.firefox_.firefox.service".to_owned(), None),
        ("snap.firefox_averylongkey.firefox.service".to_owned(), None),
        ("snap.firefox.fire_fox.service".to_owned(), None),
        ("snap.firefox.a.b.c.service".to_owned(), None),
        ("snap.firefox.hook.Configure.service".to_owned(), None),
        (format!("snap.firefox/../x.firefox-{uuid}.scope"), None),
        (format!("snap.firefox.-{uuid}.scope"), None),
    ] {
        assert_eq!(snap_of_unit(&unit), snap, "{unit}");
    }

    // A snap is one only where snapd has it installed, which is a
    // directory in a place that belongs to root.
    assert!(snap_installed("bin", &["/nonexistent", "/usr"]));
    assert!(!snap_installed("firefox", &["/nonexistent", "/usr"]));
    let mine = std::env::temp_dir().join(format!("vaultd-snaps-{}", std::process::id()));
    std::fs::create_dir_all(mine.join("firefox")).unwrap();
    assert!(!snap_installed("firefox", &[mine.to_str().unwrap()]));
    std::fs::remove_dir_all(&mine).unwrap();

    // Nothing here runs in such a unit, so nothing here is a snap.
    let pidfd = pidfd_open(std::process::id()).unwrap();
    let me = Inspector::default().inspect(pidfd.as_fd());
    assert_eq!(me.sandbox, None);
}

#[test]
fn a_shell_is_an_interpreter() {
    let inspector = Inspector::default();
    let mut child = Command::new("/bin/sh")
        .args(["-c", "read line; echo $line"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    settled(&child);
    let pidfd = pidfd_open(child.id()).unwrap();

    let shell = inspector.inspect(pidfd.as_fd());
    assert_eq!(shell.class, Class::Interpreter, "exe {}", shell.exe);
    assert!(matches!(shell.matcher(), SubjectMatch::Instance(_)));
    assert_eq!(shell.max_lifetime(), Lifetime::Process);

    drop(child.stdin.take());
    child.wait().unwrap();
}

#[test]
fn generic_tools_are_recognised_by_name() {
    for exe in [
        "/usr/bin/python3.13",
        "/usr/bin/node",
        "/usr/lib/electron37/electron",
        "/usr/bin/secret-tool",
    ] {
        assert!(is_generic_tool(exe), "{exe}");
    }
    for exe in [
        "/usr/lib/chromium/chromium",
        "/usr/bin/git",
        "/usr/bin/shotwell",
    ] {
        assert!(!is_generic_tool(exe), "{exe}");
    }
}

/// The pidfd of the process that called `connect()` on `sock`.
fn peer_pidfd(sock: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` and `len` describe a c_int the kernel may write.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the kernel installed a new descriptor we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[test]
fn a_loader_or_a_tool_that_runs_what_it_is_handed_has_no_identity() {
    for exe in [
        "/usr/lib/ld-linux-x86-64.so.2",
        "/lib/ld-musl-x86_64.so.1",
        "/usr/bin/ld.so",
        "/usr/bin/gawk",
        "/usr/bin/socat",
        "/usr/bin/curl",
    ] {
        assert!(is_generic_tool(exe), "{exe}");
    }
}

#[test]
fn an_application_id_has_the_shape_flatpak_gives_one() {
    for id in [
        "org.mozilla.firefox",
        "com.github.Some_App.Devel",
        "io.github.a-b.c",
    ] {
        assert!(is_app_id(id), "{id}");
    }
    let long = format!("org.example.{}", "a".repeat(250));
    for id in [
        "",
        "firefox",
        "org.firefox",
        "org..firefox",
        "org.example.9lives",
        "org.example.App/../../x",
        "org.example.App\nName=Firefox",
        "org.example.Ap\u{202e}p",
        "org.example.App ",
        long.as_str(),
    ] {
        assert!(!is_app_id(id), "{id:?}");
    }
}

/// A directory laid out as `/proc/PID` is for a process in a Flatpak
/// sandbox whose executable cannot be read, as in system mode before
/// the readers took the owner's effective user (see `owner.rs`).
fn sandboxed_without_exe(name: &str, tracer: u32) -> (std::path::PathBuf, Subject) {
    let dir = std::env::temp_dir().join(format!("vaultd-fake-proc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("root")).unwrap();
    std::fs::write(
        dir.join("status"),
        format!(
            "Name:\txdg-dbus-proxy\nPPid:\t0\nTracerPid:\t{tracer}\nUid:\t1000\t1000\t1000\t1000\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("cgroup"),
        "0::/user.slice/app-flatpak-org.example.App-1.scope\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("root/.flatpak-info"),
        "[Application]\nname=org.example.App\nruntime=runtime/org.example.Platform\n",
    )
    .unwrap();
    let view = View::new(PackageDb::default());
    let mut subject = Subject {
        instance: 1,
        pid: 4242,
        uid: 1000,
        exe: String::new(),
        sha256: None,
        package: None,
        sandbox: None,
        class: Class::Opaque,
        flags: Vec::new(),
        unit: None,
        ancestry: Vec::new(),
        script: None,
    };
    let fd = OwnedFd::from(File::open(&dir).unwrap());
    view.fill(&mut subject, fd.as_fd());
    (dir, subject)
}

#[test]
fn a_flatpak_app_is_known_by_its_sandbox_when_its_executable_cannot_be_read() {
    let (dir, subject) = sandboxed_without_exe("flatpak", 0);
    assert_eq!(subject.class, Class::Sandboxed, "{subject:?}");
    assert_eq!(
        subject.sandbox,
        Some(("flatpak".to_owned(), "org.example.App".to_owned()))
    );
    assert!(subject.flags.contains(&"unreadable"));
    assert_eq!(
        subject.matcher(),
        SubjectMatch::Sandbox {
            engine: "flatpak".into(),
            app_id: "org.example.App".into()
        }
    );
    std::fs::remove_dir_all(&dir).unwrap();

    // Traced, it is somebody else's to steer and has no identity.
    let (dir, subject) = sandboxed_without_exe("flatpak-traced", 77);
    assert_eq!(subject.class, Class::Opaque, "{subject:?}");
    assert_eq!(subject.sandbox, None);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_process_in_its_own_user_namespace_with_flatpak_info_is_sandboxed() {
    // What bubblewrap makes, in small: a user and mount namespace of
    // the process's own, and a root with the metadata file in it.
    let works = Command::new("unshare")
        .args(["--user", "--map-root-user", "true"])
        .status()
        .is_ok_and(|status| status.success());
    if !works {
        eprintln!("not run: no unprivileged user namespaces here");
        return;
    }
    let dir = std::env::temp_dir().join(format!("vaultd-sandbox-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = format!(
        "set -e; r={root}; mount -t tmpfs none $r; \
             printf '[Application]\\nname=org.example.Sandboxed\\n' > $r/.flatpak-info; \
             mkdir $r/usr; mount --rbind /usr $r/usr; \
             for l in bin lib lib64; do [ -e /$l ] && ln -s usr/$l $r/$l; done; \
             exec chroot $r /usr/bin/sleep 30",
        root = dir.display()
    );
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c", &script])
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    // Waits for the chroot, then looks.
    let pidfd = pidfd_open(child.id()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let subject = loop {
        let subject = Inspector::default().inspect(pidfd.as_fd());
        if subject.class == Class::Sandboxed || std::time::Instant::now() > deadline {
            break subject;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(subject.class, Class::Sandboxed, "{subject:?}");
    assert_eq!(
        subject.sandbox,
        Some(("flatpak".to_owned(), "org.example.Sandboxed".to_owned()))
    );
}

#[test]
fn a_file_on_disk_is_not_served_by_a_program_and_one_on_fuse_is() {
    let here = File::open(std::env::current_exe().unwrap()).unwrap();
    assert!(!served_by_a_program(&here));
    let proc = File::open("/proc/self/status").unwrap();
    assert!(!served_by_a_program(&proc));
    // The document portal keeps a FUSE mount in the runtime directory
    // of a session that runs one.
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && let Ok(portal) = File::open(Path::new(&dir).join("doc"))
    {
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: a live descriptor and a struct that outlives the call.
        unsafe { libc::fstatfs(portal.as_raw_fd(), &mut fs) };
        if fs.f_type as i64 == 0x6573_5546 {
            assert!(served_by_a_program(&portal));
        }
    }
}

#[test]
fn the_peer_of_a_socket_pair_is_this_process() {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    // SAFETY: getuid has no preconditions.
    assert_eq!(peer_uid(a.as_fd()).unwrap(), unsafe { libc::getuid() });
    let pidfd = peer_pidfd(a.as_fd()).unwrap();
    assert_eq!(
        Inspector::default().inspect(pidfd.as_fd()).pid,
        std::process::id()
    );
}

/// Whether `flags` has any of those a look at the mappings gives.
fn says_injected(flags: &[&'static str]) -> bool {
    flags.iter().any(|flag| {
        matches!(
            *flag,
            "injected-file" | "library-deleted" | "maps-unreadable" | "preload"
        )
    })
}

#[test]
fn the_list_of_mappings_is_read_for_what_code_can_run_from() {
    let maps = b"\
55d0c0a00000-55d0c0a02000 r--p 00000000 103:09 31011357                  /usr/bin/sleep
55d0c0a02000-55d0c0a06000 r-xp 00002000 103:09 31011357                  /usr/bin/sleep
55d0c0a06000-55d0c0a08000 r-xp 00006000 103:09 31011357                  /usr/bin/sleep
55d0c1b00000-55d0c1b21000 rwxp 00000000 00:00 0                          [heap]
7f1000000000-7f1000001000 rwxp 00000000 00:00 0\x20
7f1000002000-7f1000003000 rwxp 00000000 00:00 0
7f2000000000-7f2000100000 r-xp 00024000 103:09 30996499                  /usr/lib/libc.so.6
7f2000100000-7f2000200000 rw-p 00000000 00:2a 77                         /home/me/notes.txt
7f3000000000-7f3000001000 r-xp 00001000 00:2a 1234                       /home/me/my lib.so
7f4000000000-7f4000001000 r-xp 00000000 00:01 2049                       /memfd:payload (deleted)
7f5000000000-7f5000001000 rw-s 00000000 00:01 2050                       /memfd:pixels (deleted)
7f6000000000-7f6000001000 rw-p 00000000 00:2a 78                         /home/me/gone.txt (deleted)
7f7000000000-7f7000001000 r-xp 00000000 00:0e 1040                       anon_inode:[io_uring]
7ffd00000000-7ffd00002000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
";
    let found = executable(maps).unwrap();
    assert!(found.deleted.is_empty());
    assert_eq!(
        found.files,
        [
            (libc::makedev(0, 0x2a), 1234, &b"/home/me/my lib.so"[..]),
            (
                libc::makedev(0x103, 9),
                30996499,
                &b"/usr/lib/libc.so.6"[..]
            ),
            (libc::makedev(0x103, 9), 31011357, &b"/usr/bin/sleep"[..]),
        ]
    );

    // A library that was replaced on disk has no name there any more.
    let upgraded =
        b"7f2000000000-7f2000100000 r-xp 00024000 103:09 30996499 /usr/lib/libc.so.6 (deleted)\n";
    let found = executable(upgraded).unwrap();
    assert_eq!(found.deleted, [b"/usr/lib/libc.so.6".as_slice()]);
    assert!(found.files.is_empty());

    // Memory that never was a file on disk says nothing, whoever
    // wrote it.
    let jit = b"7f1000000000-7f1000001000 rwxp 00000000 00:00 0 \n\
                    55d0c1b00000-55d0c1b21000 rwxp 00000000 00:00 0    [heap]\n\
                    7ffd00000000-7ffd00021000 rwxp 00000000 00:00 0    [stack]\n\
                    7f4000000000-7f4000001000 r-xp 00000000 00:01 9 /memfd:doublemapper (deleted)\n";
    assert_eq!(executable(jit), Some(Executable::default()));
    assert_eq!(executable(b""), Some(Executable::default()));

    for garbled in [
        &b"7f1000000000-7f1000001000 r-xp\n"[..],
        b"7f1000000000-7f1000001000 r-x 00000000 00:2a 1 /a\n",
        b"7f1000000000-7f1000001000 r-xp 00000000 002a 1 /a\n",
        b"7f1000000000-7f1000001000 r-xp 00000000 00:zz 1 /a\n",
        b"7f1000000000-7f1000001000 r-xp 00000000 00:2a x /a\n",
    ] {
        assert_eq!(executable(garbled), None, "{garbled:?}");
    }
}

#[test]
fn a_system_binary_started_as_it_is_has_nothing_injected() {
    let inspector = Inspector::default();
    let mut child = Command::new("/usr/bin/sleep")
        .arg("30")
        .env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_AUDIT")
        .spawn()
        .unwrap();
    settled(&child);
    let pidfd = pidfd_open(child.id()).unwrap();

    // Twice: the second look goes by what the first remembered.
    for _ in 0..2 {
        let sleep = inspector.inspect(pidfd.as_fd());
        assert!(
            matches!(sleep.class, Class::Package | Class::System),
            "class {:?}, flags {:?}",
            sleep.class,
            sleep.flags
        );
        assert!(!says_injected(&sleep.flags), "{:?}", sleep.flags);
    }
    assert!(!inspector.view.mapped.lock().unwrap().is_empty());

    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_start_up_environment_that_preloads_what_is_no_system_file_says_so() {
    let env =
        |vars: &[&str]| -> Vec<u8> { vars.iter().flat_map(|var| var.bytes().chain([0])).collect() };
    // Nothing, bare names, and a library of the system by its path.
    let library = [
        "/usr/lib/libc.so.6",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
    ]
    .into_iter()
    .find(|path| Path::new(path).is_file() && root_owned_chain(Path::new(path)));
    assert!(!preloads(&env(&["HOME=/home/ada", "PATH=/proc/self/fd/3"])));
    assert!(!preloads(&env(&["LD_PRELOAD=", "LD_AUDIT="])));
    assert!(!preloads(&env(&[
        "LD_PRELOAD=libgamemodeauto.so.0 libm.so.6"
    ])));
    if let Some(library) = library {
        assert!(!preloads(&env(&[&format!(
            "LD_PRELOAD=libm.so.6:{library}"
        )])));
    }
    // A file in memory, a file of the user's, a path the loader
    // fills in, and one that is not there.
    for var in [
        "LD_PRELOAD=/proc/self/fd/3",
        "LD_PRELOAD=libm.so.6 /dev/fd/3",
        "LD_AUDIT=/memfd:payload",
        "LD_PRELOAD=/tmp/x.so",
        "LD_PRELOAD=$ORIGIN/x.so",
        "LD_PRELOAD=./x.so",
        "LD_AUDIT=/usr/lib/no-such-library-anywhere.so",
    ] {
        assert!(preloads(&env(&["HOME=/home/ada", var])), "{var}");
    }
}

#[test]
fn a_system_binary_started_to_preload_a_file_in_memory_is_opaque() {
    // The loader finds nothing at the path and goes on, as it would
    // have gone on with a library it did find there: the program is
    // sleep either way, and the mappings show nothing.
    let inspector = Inspector::default();
    let mut child = Command::new("/usr/bin/sleep")
        .arg("30")
        .env("LD_PRELOAD", "/proc/self/fd/99")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_AUDIT")
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    settled(&child);
    let pidfd = pidfd_open(child.id()).unwrap();
    let sleep = inspector.inspect(pidfd.as_fd());
    assert_eq!(sleep.class, Class::Opaque, "flags {:?}", sleep.flags);
    assert_eq!(sleep.flags, ["preload"]);
    assert_eq!(sleep.max_lifetime(), Lifetime::Once);
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_system_binary_with_a_library_of_the_users_preloaded_is_opaque() {
    // A copy of a library of the system is a file of the user's once
    // it is in a directory of theirs, whatever is in it.
    let Some(library) = [
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib",
        "/lib64",
    ]
    .iter()
    .flat_map(|dir| {
        ["libm.so.6", "libutil.so.1", "libdl.so.2"].map(|name| Path::new(dir).join(name))
    })
    .find(|path| path.is_file()) else {
        eprintln!("skipped: no library of the C library was found to preload a copy of");
        return;
    };
    let dir = std::env::temp_dir().join(format!("vaultd-preload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("preloaded.so");
    std::fs::copy(&library, &copy).unwrap();

    let inspector = Inspector::default();
    let mut child = Command::new("/usr/bin/sleep")
        .arg("30")
        .env("LD_PRELOAD", &copy)
        .spawn()
        .unwrap();
    settled(&child);
    // The loader maps the library a moment after the program is the
    // child's own.
    let maps = format!("/proc/{}/maps", child.id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !std::fs::read_to_string(&maps).is_ok_and(|maps| maps.contains("preloaded.so")) {
        assert!(
            std::time::Instant::now() < deadline,
            "the library was never loaded"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let pidfd = pidfd_open(child.id()).unwrap();

    let sleep = inspector.inspect(pidfd.as_fd());
    assert_eq!(sleep.class, Class::Opaque, "flags {:?}", sleep.flags);
    assert_eq!(sleep.flags, ["injected-file", "preload"]);
    assert_eq!(sleep.package, None);
    assert!(matches!(sleep.matcher(), SubjectMatch::Instance(_)));
    assert_eq!(sleep.max_lifetime(), Lifetime::Once);

    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn code_mapped_from_a_file_that_was_deleted_is_seen() {
    // This test is a program of the user's and is not looked at this
    // way when it calls, so the look is taken directly.
    let exe = std::env::current_exe().unwrap();
    let meta = exe.metadata().unwrap();
    let program = Program {
        dev: meta.dev(),
        ino: meta.ino(),
        path: exe.as_os_str().as_bytes(),
        renumbered: renumbered(&exe),
    };
    let dir = File::open("/proc/self").unwrap();
    let view = View::new(PackageDb::default());
    let before = view.injected(dir.as_fd(), &program);
    assert!(!before.contains(&"library-deleted"), "{before:?}");

    let path = std::env::temp_dir().join(format!("vaultd-mapped-{}", std::process::id()));
    let file = File::create_new(&path).unwrap();
    file.set_len(4096).unwrap();
    let file = File::open(&path).unwrap();
    // SAFETY: a new mapping of a live descriptor, placed by the kernel.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if page == libc::MAP_FAILED {
        std::fs::remove_file(&path).unwrap();
        eprintln!("skipped: files in the temporary directory cannot be mapped to run");
        return;
    }
    let there = view.injected(dir.as_fd(), &program);
    std::fs::remove_file(&path).unwrap();
    let gone = view.injected(dir.as_fd(), &program);
    // SAFETY: the mapping made above, which nothing else knows of.
    unsafe { libc::munmap(page, 4096) };

    assert!(there.contains(&"injected-file"), "{there:?}");
    assert!(!there.contains(&"library-deleted"), "{there:?}");
    assert!(gone.contains(&"library-deleted"), "{gone:?}");
}
