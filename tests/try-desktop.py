#!/usr/bin/env python3
"""Try the release binaries on a private bus with a disposable vault and gh."""
import argparse
import os
from pathlib import Path
import select
import shutil
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="test the full desktop flow without opening a window")
    args = parser.parse_args()
    binaries = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).resolve().parents[1] / "target")) / "release"
    gh = shutil.which("gh")
    if not gh or not (binaries / "vault-desktop").exists():
        sys.exit("Install gh and run cargo build --release first.")
    with tempfile.TemporaryDirectory(prefix="vault-demo-", dir="/tmp") as work, ExitStack() as stack:
        root = Path(work)
        sock = root / "core.sock"
        config = root / "bus.conf"
        # Deliberately omit the desktop's service activation directories.
        config.write_text(f"""<busconfig>
          <type>session</type><listen>unix:dir={root}</listen><auth>EXTERNAL</auth>
          <policy context="default"><allow send_destination="*"/>
          <allow receive_sender="*"/><allow own="*"/></policy></busconfig>""")

        def start(*command, **kwargs):
            proc = sp.Popen(command, **kwargs)

            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(stop)
            return proc

        bus = start("dbus-daemon", "--nofork", "--print-address", f"--config-file={config}", stdout=sp.PIPE, text=True)
        address = bus.stdout.readline().strip()
        if not address:
            sys.exit("Private bus did not start.")
        env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=address, VAULT_PROMPT_THEME="dark")
        core = start(binaries / "vaultd", "--socket", sock, "--data-dir", root / "data", "--no-ssh-agent", env=env)
        for _ in range(100):
            if sock.exists():
                break
            if core.poll() is not None:
                sys.exit("Demo core exited.")
            time.sleep(.05)
        with (root / "recovery").open("xb") as recovery:
            fd = recovery.fileno()
            sp.run([binaries / "vaultctl", "--socket", sock, "--password-fd", "0",
                    "--recovery-fd", str(fd), "init"], pass_fds=(fd,),
                   input=b"demo\n", stdout=sp.DEVNULL, env=env, check=True)
        session = start(binaries / "vault-session", "--socket", sock, "--keep-open-on-sleep",
                        "--keep-open-on-exit", env=env, stderr=sp.PIPE, text=True)
        if not select.select([session.stderr], [], [], 10)[0]:
            sys.exit("Private Secret Service did not start.")
        ready = session.stderr.readline()
        if "serving org.freedesktop.secrets" not in ready:
            sys.exit(ready or "Demo service exited.")

        def lookup():
            # No user config, environment credentials, or token output.
            return sp.run([gh, "auth", "token", "--hostname", "github.com"], cwd=root,
                          env={"HOME": work, "GH_CONFIG_DIR": work, "GH_NO_UPDATE_NOTIFIER": "1",
                               "DBUS_SESSION_BUS_ADDRESS": address},
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30).returncode == 0

        if args.check:
            sp.run(["cargo", "test", "--offline", "--locked", "-p", "vault-desktop",
                    "--", "--ignored", "--exact", "tests::disposable_gh_demo",
                    "backend::lock::tests::folio_signal_on_a_private_bus"],
                   cwd=Path(__file__).resolve().parents[1],
                   env=dict(env, VAULTD_DEMO_DIR=work), check=True)
            return
        window = start(binaries / "vault-desktop", "--socket", sock, env=env)
        print("Disposable vault. Password is demo. Use only sample data.\n"
              "Create a token, enter gh and click Detect lookup.\n"
              "Press Enter here to request the token. Connect it, approve with demo, then press Enter again.\n"
              "Close the window or type q to delete this demo vault.", file=sys.stderr)
        while window.poll() is None:
            if select.select([sys.stdin], [], [], .25)[0]:
                line = sys.stdin.readline()
                if not line or line.strip() == "q":
                    return
                if lookup():
                    print("gh received the sample token.", file=sys.stderr)
                else:
                    print("gh received no token. Check the desktop window.", file=sys.stderr)
        if window.returncode:
            sys.exit(window.returncode)


if __name__ == "__main__":
    main()
