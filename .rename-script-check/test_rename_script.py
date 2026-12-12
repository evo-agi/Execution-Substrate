#!/usr/bin/env python3
"""Tests for rename-caller-credential-vars.sh.

Usage: python3 -I test_rename_script.py BASH SCRIPT
Runs SCRIPT with BASH in throwaway HOME folders and prints one line per
check, then "RESULT: n passed, m failed". Exit 0 only if all pass. Run it as
a user that is not root (the unwritable-file case needs that).
"""
import os, stat, subprocess, sys, tempfile, shutil

BASH, SCRIPT = sys.argv[1], os.path.abspath(sys.argv[2])
results = []

def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else "  -- " + detail))

def run(home, args=(), extra_env=None, tmpdir=None):
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home,
           "TMPDIR": tmpdir or os.path.join(home, "..", "tmp"), "LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"}
    if extra_env:
        env.update(extra_env)
    p = subprocess.run([BASH, SCRIPT, *args], env=env, capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

def fresh():
    base = tempfile.mkdtemp(prefix="rename-test-")
    home = os.path.join(base, "home"); os.mkdir(home)
    os.mkdir(os.path.join(base, "tmp"))
    return base, home

def write(path, data, mode=0o644):
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)

def read(path):
    with open(path, "rb") as f:
        return f.read()

def backups(folder):
    return sorted(n for n in os.listdir(folder) if ".bak-caller-rename-" in n)

ORIGINAL = (b'# credentials for the ES helpers\n'
            b'export OPERATOR_CERT="/Users/x/certs/caller.pem"\n'
            b'export OPERATOR_KEY=/Users/x/certs/caller-key.pem\n'
            b'pair=OPERATOR_CERT:OPERATOR_KEY\n'
            b'echo "${OPERATOR_CERT}" $OPERATOR_KEY\n'
            b'export REMOTE_ALPHA_OPERATOR_CERT_PATH=/keep\n'
            b'MY_OPERATOR_CERT=keep OPERATOR_CERTS=keep OPERATOR_KEY2=keep operator_cert=keep\n'
            b'OPERATOR_KEY\n')
EXPECTED = (b'# credentials for the ES helpers\n'
            b'export CALLER_CERT="/Users/x/certs/caller.pem"\n'
            b'export CALLER_KEY=/Users/x/certs/caller-key.pem\n'
            b'pair=CALLER_CERT:CALLER_KEY\n'
            b'echo "${CALLER_CERT}" $CALLER_KEY\n'
            b'export REMOTE_ALPHA_OPERATOR_CERT_PATH=/keep\n'
            b'MY_OPERATOR_CERT=keep OPERATOR_CERTS=keep OPERATOR_KEY2=keep operator_cert=keep\n'
            b'CALLER_KEY\n')

# 1. dry run changes nothing and says what would change
base, home = fresh()
zshrc = os.path.join(home, ".zshrc"); write(zshrc, ORIGINAL, 0o640)
os.utime(zshrc, (1700000000, 1700000000)); orig_mtime = 1700000000
rc, out, err = run(home)
check("dry run exits 0", rc == 0, f"rc={rc} err={err}")
check("dry run leaves the file as it was", read(zshrc) == ORIGINAL)
check("dry run makes no backup", backups(home) == [])
check("dry run names the file", f"will change: {zshrc}" in out, out)
check("dry run shows old and new lines", '    old: export OPERATOR_CERT="/Users/x/certs/caller.pem"' in out and '    new: export CALLER_CERT="/Users/x/certs/caller.pem"' in out, out)
check("dry run status line", "STATUS: dry run, 1 file(s) would change. Run again with --apply to change them." in out, out)

# 2. apply renames whole names only, keeps mode, makes one exact backup
rc, out, err = run(home, ["--apply"])
check("apply exits 0", rc == 0, f"rc={rc} err={err}")
check("apply renames whole names only", read(zshrc) == EXPECTED, repr(read(zshrc)))
check("apply keeps the file mode", stat.S_IMODE(os.stat(zshrc).st_mode) == 0o640, oct(os.stat(zshrc).st_mode))
b = backups(home)
check("apply makes one backup", len(b) == 1, str(b))
check("backup holds the original bytes", b and read(os.path.join(home, b[0])) == ORIGINAL)
check("backup keeps the file mode", b and stat.S_IMODE(os.stat(os.path.join(home, b[0])).st_mode) == 0o640)
check("backup keeps the file time", b and int(os.stat(os.path.join(home, b[0])).st_mtime) == orig_mtime)
check("apply status line", "STATUS: renamed in 1 file(s)." in out, out)
check("temp folder left empty", os.listdir(os.path.join(base, "tmp")) == [], str(os.listdir(os.path.join(base, "tmp"))))

# 3. running it again changes nothing
before = read(zshrc)
rc, out, err = run(home, ["--apply"])
check("second apply exits 0", rc == 0, f"rc={rc} err={err}")
check("second apply changes nothing", read(zshrc) == before and len(backups(home)) == 1)
check("second apply says nothing to rename", f"unchanged: {zshrc}" in out and "STATUS: nothing to rename in 1 startup file(s)." in out, out)
shutil.rmtree(base)

# 4. a symlinked startup file stays a symlink; its target is renamed
base, home = fresh()
os.mkdir(os.path.join(home, "dotfiles"))
target = os.path.join(home, "dotfiles", "zshrc"); write(target, ORIGINAL)
link = os.path.join(home, ".zshrc"); os.symlink(target, link)
rc, out, err = run(home, ["--apply"])
check("symlink: apply exits 0", rc == 0, f"rc={rc} err={err}")
check("symlink: still a symlink to the same target", os.path.islink(link) and os.readlink(link) == target)
check("symlink: target renamed", read(target) == EXPECTED)
shutil.rmtree(base)

# 5. bytes that are not UTF-8 under a UTF-8 locale; no newline at the end
base, home = fresh()
latin = b'# caf\xe9 au lait\nexport OPERATOR_CERT=/c\xe9rt.pem\nexport OPERATOR_KEY=/k'
latin_expected = b'# caf\xe9 au lait\nexport CALLER_CERT=/c\xe9rt.pem\nexport CALLER_KEY=/k'
bp = os.path.join(home, ".bash_profile"); write(bp, latin)
rc, out, err = run(home, ["--apply"])
check("non-UTF-8 bytes: apply exits 0", rc == 0, f"rc={rc} err={err}")
got = read(bp)
check("non-UTF-8 bytes: renamed, other bytes kept", got in (latin_expected, latin_expected + b"\n"), repr(got))
print("  info: missing final newline " + ("kept" if got == latin_expected else "added by this sed"))
shutil.rmtree(base)

# 6. a file with no old name is not touched at all (no final newline either)
base, home = fresh()
bashrc = os.path.join(home, ".bashrc"); write(bashrc, b"alias ll='ls -l'")
st = os.stat(bashrc)
rc, out, err = run(home, ["--apply"])
check("no old name: exits 0 with nothing to rename", rc == 0 and "STATUS: nothing to rename in 1 startup file(s)." in out, out + err)
check("no old name: file bytes and mtime unchanged", read(bashrc) == b"alias ll='ls -l'" and os.stat(bashrc).st_mtime_ns == st.st_mtime_ns)
check("no old name: no backup", backups(home) == [])
shutil.rmtree(base)

# 7. ZDOTDIR, a named file, the same file named twice, a missing named file
base, home = fresh()
zdot = os.path.join(home, "zdot"); os.mkdir(zdot)
zz = os.path.join(zdot, ".zshrc"); write(zz, b"export OPERATOR_KEY=/k\n")
other = os.path.join(home, "es.env"); write(other, b"OPERATOR_CERT=/c\n")
zshrc = os.path.join(home, ".zshrc"); write(zshrc, b"export OPERATOR_CERT=/c\n")
missing = os.path.join(home, "nope.env")
rc, out, err = run(home, ["--apply", other, zshrc, missing], {"ZDOTDIR": zdot})
check("named files: exits 1 because one is missing", rc == 1, f"rc={rc}")
check("named files: missing one reported", f"not found (skipped): {missing}" in out and "1 problem(s) above" in err, out + err)
check("named files: ZDOTDIR file renamed", read(zz) == b"export CALLER_KEY=/k\n")
check("named files: named file renamed", read(other) == b"CALLER_CERT=/c\n")
check("named files: file named twice handled once", out.count(f": {zshrc}\n") == 1 and read(zshrc) == b"export CALLER_CERT=/c\n", out)
check("named files: status counts 3", "STATUS: renamed in 3 file(s)." in out, out)
shutil.rmtree(base)

# 8. a file the user cannot write is reported, not half-changed
base, home = fresh()
ro = os.path.join(home, ".profile"); write(ro, b"export OPERATOR_CERT=/c\n", 0o444)
rc, out, err = run(home, ["--apply"])
check("unwritable: exits 1", rc == 1, f"rc={rc} out={out} err={err}")
check("unwritable: reported", "NOT changed: you cannot write to this file" in out, out)
check("unwritable: file and folder unchanged", read(ro) == b"export OPERATOR_CERT=/c\n" and backups(home) == [])
os.chmod(ro, 0o644)
shutil.rmtree(base)

# 9. options, help, empty home, the note about this terminal
base, home = fresh()
rc, out, err = run(home, ["--force"])
check("unknown option exits 2", rc == 2 and "unknown option: --force" in err, f"rc={rc} {err}")
rc, out, err = run(home, ["--help"])
check("--help exits 0 and prints the header", rc == 0 and out.startswith("Renames OPERATOR_CERT and OPERATOR_KEY") and "#" not in out.splitlines()[0], out[:200])
rc, out, err = run(home)
check("no startup files: nothing to rename in 0", rc == 0 and "STATUS: nothing to rename in 0 startup file(s)." in out, out + err)
check("no note when the old names are unset", "note:" not in out)
rc, out, err = run(home, extra_env={"OPERATOR_CERT": "/c"})
check("note when this terminal sets an old name", "note: this terminal still has OPERATOR_CERT or OPERATOR_KEY set" in out, out)
shutil.rmtree(base)

failed = results.count(False)
print(f"RESULT: {len(results) - failed} passed, {failed} failed  (bash: {BASH}, script: {SCRIPT})")
sys.exit(1 if failed else 0)
