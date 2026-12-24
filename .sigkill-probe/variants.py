"""Repeats small shell scripts that get SIGTERM, and counts how they end.

Usage: variants.py BASH TRIES. A script that ends by SIGKILL is the fault this
probe looks for: nothing here sends SIGKILL.
"""
import collections
import concurrent.futures
import os
import signal
import subprocess
import sys
import tempfile
import time

bash, tries = sys.argv[1], int(sys.argv[2])

SIGNAL_IN_SUBSTITUTION = "x=$(/bin/sh -c 'kill -TERM \"$1\"; exec /bin/cat /dev/null' sh $$)\necho after\n"
SIGNAL_IN_CHILD = "/bin/sh -c 'kill -TERM \"$1\"; exec /bin/cat /dev/null' sh $$\necho after\n"
HEREDOC = "/bin/cat - a b <<'TXT' >/dev/null 2>&1\ntext\nTXT\n"
FULL = (
    "finalize() {\n  local exit_code=$?\n  trap '' INT TERM HUP\n  trap - PIPE; trap '' PIPE\n"
    "  y=\"$(echo hi)\"\n  " + HEREDOC + "  echo finalized\n  exit \"${exit_code}\"\n}\n"
    "trap finalize EXIT\ntrap '' PIPE\n"
)
VARIANTS = {
    "no_trap": SIGNAL_IN_SUBSTITUTION,
    "exit_trap_colon": "trap : EXIT\n" + SIGNAL_IN_SUBSTITUTION,
    "exit_trap_exit": "f() { exit 3; }\ntrap f EXIT\n" + SIGNAL_IN_SUBSTITUTION,
    "exit_trap_substitution": "f() { y=\"$(echo hi)\"; }\ntrap f EXIT\n" + SIGNAL_IN_SUBSTITUTION,
    "exit_trap_ignores_term": "f() { trap '' INT TERM HUP; }\ntrap f EXIT\n" + SIGNAL_IN_SUBSTITUTION,
    "ignores_term_and_exits": "f() { trap '' INT TERM HUP; exit 3; }\ntrap f EXIT\n" + SIGNAL_IN_SUBSTITUTION,
    "full": FULL + SIGNAL_IN_SUBSTITUTION,
    "full_child": FULL + SIGNAL_IN_CHILD,
    "full_in_function": FULL + "g() {\n" + SIGNAL_IN_SUBSTITUTION + "}\ng\n",
}


def once(path):
    done = subprocess.run([bash, path], stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


with tempfile.TemporaryDirectory() as folder:
    for name, text in VARIANTS.items():
        path = os.path.join(folder, name + ".sh")
        with open(path, "w", encoding="utf-8") as out:
            out.write("set -euo pipefail\n" + text)
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            ends = list(pool.map(once, [path] * tries))
        counts = collections.Counter(code for code, _, _ in ends)
        print(f"{name}: {dict(counts)} in {time.monotonic() - start:.0f} s", flush=True)
        for code, out, err in [end for end in ends if end[0] == -signal.SIGKILL][:3]:
            print(f"  killed: stdout={out!r} stderr={err!r}", flush=True)
