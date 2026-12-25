"""Preserve source mtimes only for identical files from a successful build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

manifest = Path("target/workspace-inputs.json")
previous = json.loads(manifest.read_text()) if manifest.exists() else {}
current = {}
reused = 0

# Checkout gives every file a new mtime. Cargo would rebuild every local
# crate even on an exact cache hit. Compare actual contents, including
# embedded assets, rather than assuming commit dates reflect file changes.
files = subprocess.check_output(
    ["git", "-c", f"safe.directory={Path.cwd()}", "ls-files", "-z"]
)
for name in os.fsdecode(files).split("\0"):
    if not name:
        continue
    path = Path(name)
    if path.is_symlink() or not path.is_file():
        continue
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    old = previous.get(name)
    if old and old[0] == digest:
        os.utime(path, ns=(path.stat().st_atime_ns, old[1]))
        reused += 1
    # Tar stores the build fingerprints with whole-second precision.
    current[name] = [digest, int(path.stat().st_mtime) * 1_000_000_000]

manifest.parent.mkdir(exist_ok=True)
manifest.write_text(json.dumps(current))
print(f"Restored timestamps for {reused} of {len(current)} inputs")
