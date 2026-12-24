"""Counts crashes of busy shell scripts, with and without a signal.

Usage: rates.py BASH TRIES. Nothing here sends SIGKILL before 20 s.
"""
import collections
import concurrent.futures
import os
import random
import signal
import subprocess
import sys
import tempfile
import time

bash, tries = sys.argv[1], int(sys.argv[2])
ON_EXIT = "finalize() { local code=$?; trap '' INT TERM HUP; y=\"$(echo hi)\"; echo finalized; exit \"${code}\"; }\ntrap finalize EXIT\n"
BUSY = "echo ready\nwhile :; do x=\"$(printf '%020000d' 0)\"; x=\"${x}${x}\"; done\n"
ENDS = "echo ready\nfor (( i = 0; i < 40; i++ )); do x=\"$(printf '%020000d' 0)\"; x=\"${x}${x}\"; done\n"
AGAIN = "trap 'trap - TERM; kill -TERM $$' TERM\n"
VARIANTS = [
    ("no signal at all, no trap", ENDS, False),
    ("no signal at all, EXIT trap", ON_EXIT + ENDS, False),
    ("SIGTERM, no trap", BUSY, True),
    ("SIGTERM, EXIT trap", ON_EXIT + BUSY, True),
    ("SIGTERM, EXIT trap and TERM trap that signals again", ON_EXIT + AGAIN + BUSY, True),
]


def once(path, signaled):
    run = subprocess.Popen([bash, path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    run.stdout.readline()
    if signaled:
        time.sleep(random.uniform(0, 0.02))
        os.kill(run.pid, signal.SIGTERM)
    try:
        out, _ = run.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        os.killpg(run.pid, signal.SIGKILL)
        run.communicate()
        return "hangs", False
    return run.returncode, b"finalized" in out


with tempfile.TemporaryDirectory() as folder:
    for name, text, signaled in VARIANTS:
        path = os.path.join(folder, "script.sh")
        with open(path, "w", encoding="utf-8") as out:
            out.write("set -euo pipefail\n" + text)
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            counts = collections.Counter(pool.map(lambda _: once(path, signaled), range(tries)))
        print(f"{name}: {dict(counts)} in {time.monotonic() - start:.0f} s", flush=True)
