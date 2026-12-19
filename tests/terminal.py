#!/usr/bin/env python3
"""Exercise only local binaries and a disposable core with a real controlling PTY."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess as sp
import tempfile
import termios
import time

BIN = Path(os.environ.get("VAULTD_TEST_BIN", Path(__file__).resolve().parents[1] / "target/debug"))


def terminal(command, steps, width=80, display=False, interrupt=False, env=None):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, width, 0, 0))

    def control():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    transcript = bytearray()

    def read():
        assert select.select([master], [], [], 12)[0], "terminal prompt timed out"
        try:
            part = os.read(master, 16384)
        except OSError as error:
            if error.errno == errno.EIO:
                return False
            raise
        transcript.extend(part)
        return bool(part)

    try:
        process = sp.Popen(command, stdin=slave, stdout=slave if display else sp.PIPE,
                           stderr=sp.PIPE, preexec_fn=control, env=env if env is not None else dict(os.environ, TERM="xterm"))
    finally:
        os.close(slave)
    try:
        pos = 0
        for expected, answer in steps:
            while transcript.find(expected, pos) < 0:
                assert read(), f"missing prompt {expected!r}"
            pos = transcript.find(expected, pos) + len(expected)
            if expected.endswith(b"password:"):
                assert not termios.tcgetattr(master)[3] & termios.ECHO, "echo enabled at prompt"
            os.write(master, answer if interrupt else answer + b"\n")
        while read():
            pass
        out, err = process.communicate(timeout=10)
        status = -signal.SIGINT if interrupt else 0
        assert process.returncode == status and not out and not err, "unexpected terminal command output"
        assert termios.tcgetattr(master)[3] & termios.ECHO, "echo was not restored"
        return bytes(transcript).replace(b"\r\n", b"\n")
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill()
        process.wait()


def exercise(sock):
    ctl = [BIN / "vaultctl", "--socket", sock]
    password = b"terminal-only-canary"
    save = (b"Press Enter when saved.", b"")
    screen = terminal(ctl + ["init"], [
        (b"Show the recovery code", b"y"),
        (b"New vault password:", password),
        (b"Confirm vault password:", b"mismatch"),
        (b"New vault password:", password),
        (b"Confirm vault password:", password),
        save,
    ])
    assert b"Passwords differ." in screen
    rotate = terminal(ctl + ["recovery", "rotate"], [
        (b"Replace the recovery code", b"yes"),
        (b"Vault password:", password),
        save,
    ])
    for view in (screen, rotate):
        assert password not in view and b"mismatch" not in view
        assert b"\x1b[?1049h" in view and b"\x1b[?1049l" in view
    def code(view):
        return view.split(b"Recovery code\n\n")[1].splitlines()[0]

    terminal(ctl + ["app"], [(b"Vault password:", b"\x03")], interrupt=True)
    assert code(screen) and code(rotate) and code(screen) != code(rotate)
    label = "hostile\x1b[2J\u202e " + "x" * 46
    secret = b"data-canary\x1b[1A"
    added = sp.run(ctl + ["--password-fd", "0", "item", "create", label, "--print-id"],
                   input=password + b"\n" + secret, capture_output=True, check=True)
    item = added.stdout.strip().decode("ascii")
    for width in (40, 60, 80, 120):
        view = terminal(ctl + ["item"], [(b"Vault password:", password)], width, True)
        assert secret not in view and b"\x1b" not in view and view.isascii()
        assert item[:12].encode() in view and all(len(line) <= width for line in view.splitlines())
    view = terminal(ctl + ["item", "reveal", item], [(b"Vault password:", password)])
    assert b"data-canary" in view and b"\x1b" not in view
    raw = sp.run(ctl + ["--password-fd", "0", "item", "get", item],
                 input=password + b"\n", capture_output=True, check=True)
    assert raw.stdout == secret and not raw.stderr


def help_output():
    env = dict(os.environ, TERM="xterm")
    env.pop("NO_COLOR", None)
    for args in ([], ["key"], ["app", "show"]):
        cmd = [BIN / "vaultctl", *args, "--help"]
        plain = sp.run(cmd, capture_output=True, env=env, check=True)
        assert not plain.stderr and plain.stdout.isascii() and b"\x1b" not in plain.stdout
        colored = terminal(cmd, [], display=True, env=env)
        assert b"\x1b[36m" in colored and b"\x1b[1m" in colored
        for disabled in (dict(env, NO_COLOR="1"), dict(env, TERM="dumb")):
            assert terminal(cmd, [], display=True, env=disabled) == plain.stdout


def main():
    help_output()
    with tempfile.TemporaryDirectory(prefix="vault-terminal-") as directory:
        root = Path(directory)
        sock = root / "core.sock"
        core = sp.Popen([BIN / "vaultd", "--socket", sock, "--data-dir", root / "store",
                         "--no-ssh-agent", "--no-prompter"])
        try:
            for _ in range(150):
                if sock.exists():
                    break
                assert core.poll() is None
                time.sleep(.02)
            exercise(sock)
        finally:
            core.terminate()
            core.wait(timeout=10)


if __name__ == "__main__":
    main()
