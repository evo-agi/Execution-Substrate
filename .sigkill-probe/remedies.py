"""Sends SIGTERM to busy shell scripts at chance moments and counts how they end.

Usage: remedies.py BASH TRIES. Nothing here sends SIGKILL before 10 s, so an
end by SIGKILL before that is a crash of bash.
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
TERM_EXIT = "trap 'exit 143' TERM\n"
TERM_AGAIN = "trap 'trap - TERM; kill -TERM $$' TERM\n"
BUSY_VARIANTS = {
    "busy, no trap": BUSY,
    "busy, EXIT trap (as in the helpers)": ON_EXIT + BUSY,
    "busy, EXIT trap and TERM trap that exits": ON_EXIT + TERM_EXIT + BUSY,
    "busy, EXIT trap and TERM trap that signals again": ON_EXIT + TERM_AGAIN + BUSY,
}
WAITING_VARIANTS = {
    "waits for a child, EXIT trap": ON_EXIT + "echo ready\nx=\"$(sleep 3)\"\n",
    "waits for a child, EXIT and TERM trap": ON_EXIT + TERM_AGAIN + "echo ready\nx=\"$(sleep 3)\"\n",
    "child in the background and wait, EXIT and TERM trap": ON_EXIT + TERM_AGAIN + "echo ready\nsleep 3 >/dev/null 2>&1 &\nwait $!\n",
}


def once(path, low, high):
    run = subprocess.Popen([bash, path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    run.stdout.readline()
    time.sleep(random.uniform(low, high))
    start = time.monotonic()
    os.kill(run.pid, signal.SIGTERM)
    try:
        out, _ = run.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(run.pid, signal.SIGKILL)
        run.communicate()
        return "hangs", False, 10.0
    return run.returncode, b"finalized" in out, time.monotonic() - start


def report(name, text, count, low, high, folder):
    path = os.path.join(folder, "script.sh")
    with open(path, "w", encoding="utf-8") as out:
        out.write("set -euo pipefail\n" + text)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        ends = list(pool.map(lambda _: once(path, low, high), range(count)))
    counts = collections.Counter((code, "finalized" if done else "not finalized") for code, done, _ in ends)
    slowest = max(seconds for _, _, seconds in ends)
    print(f"{name}: {dict(counts)}, slowest end {slowest:.2f} s", flush=True)


print(bash, subprocess.run([bash, "--version"], capture_output=True, text=True).stdout.splitlines()[0])
with tempfile.TemporaryDirectory() as folder:
    for name, text in BUSY_VARIANTS.items():
        report(name, text, tries, 0.0, 0.05, folder)
    for name, text in WAITING_VARIANTS.items():
        report(name, text, 6, 0.3, 0.4, folder)
