#!/usr/bin/env python3
"""Print initialized SoftHSM token slots as TSV: index, slot_id, label."""
import os
import re
import subprocess
import sys

util = os.environ["HSM_UTIL"]
conf = os.environ.get("SOFTHSM2_CONF", "")
env = os.environ.copy()
if conf:
    env["SOFTHSM2_CONF"] = conf
r = subprocess.run([util, "--show-slots"], env=env, capture_output=True, text=True)
if r.returncode != 0:
    sys.stderr.write(r.stderr or r.stdout)
    sys.exit(r.returncode or 1)
slots = []
cur = None
in_token = False
for line in r.stdout.splitlines():
    m = re.match(r"Slot\s+(\d+)\s*$", line)
    if m:
        if cur is not None:
            slots.append(cur)
        cur = {"slot_id": int(m.group(1)), "label": "", "init": False}
        in_token = False
        continue
    if cur is None:
        continue
    if line.strip().startswith("Token info:"):
        in_token = True
        continue
    s = line.strip()
    if in_token and s.startswith("Initialized:"):
        cur["init"] = "yes" in s.lower()
    elif in_token and s.startswith("Label:"):
        cur["label"] = s.split(":", 1)[1].strip()
if cur is not None:
    slots.append(cur)
idx = 0
for s in slots:
    if not s["init"]:
        continue
    print("%d\t%d\t%s" % (idx, s["slot_id"], s["label"]))
    idx += 1
