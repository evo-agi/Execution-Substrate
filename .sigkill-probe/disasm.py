"""Shows the functions of /bin/bash that the crash reports name.

Usage: disasm.py REPORT...  Prints, for each bash frame of the first report,
the function that holds it: its address, the system functions it calls and the
instructions just before the return address.
"""
import json
import re
import subprocess
import sys

BASE = 0x100000000
text = subprocess.run(["otool", "-arch", "arm64e", "-tV", "/bin/bash"], capture_output=True, text=True, check=True).stdout
lines, at = [], {}
for line in text.splitlines():
    match = re.match(r"^([0-9a-f]{16})\t(.*)$", line)
    if match:
        at[int(match.group(1), 16)] = len(lines)
        lines.append((int(match.group(1), 16), match.group(2)))
starts = [i for i, (_, op) in enumerate(lines) if op.startswith("pacibsp")]
print(len(lines), "instructions,", len(starts), "functions that sign their return address")


def function_of(index):
    begin = max(i for i in starts if i <= index)
    later = [i for i in starts if i > index]
    return begin, later[0] if later else len(lines)


def shown(report):
    body = open(report, encoding="utf-8").read().split("\n", 1)[1]
    crash = json.loads(body)
    frames = crash["threads"][crash["faultingThread"]]["frames"]
    print("==", report.rsplit("/", 1)[-1], crash.get("asi"))
    for frame in frames:
        print("  image", frame["imageIndex"], "offset", frame["imageOffset"], frame.get("symbol", ""))
    return [frame["imageOffset"] for frame in frames if frame["imageIndex"] == 0]


offsets = [shown(report) for report in sys.argv[1:]][0]
for offset in offsets[:12]:
    index = at.get(BASE + offset)
    if index is None:
        print("no instruction at", hex(BASE + offset))
        continue
    begin, end = function_of(index)
    stubs = []
    for _, op in lines[begin:end]:
        found = re.search(r"symbol stub for: (\S+)|literal pool for: (\".*\")", op)
        if found:
            name = found.group(1) or found.group(2)
            if name not in stubs:
                stubs.append(name)
    print(f"\n-- frame {offset}: function {lines[begin][0]:#x}, {end - begin} instructions, uses {stubs[:40]}")
    for address, op in lines[max(begin, index - 7):index + 1]:
        print(f"   {address:#x} {op}")
