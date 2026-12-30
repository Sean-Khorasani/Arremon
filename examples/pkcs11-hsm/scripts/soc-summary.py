#!/usr/bin/env python3
"""Aggregate Arremon WAF SOC audit JSONL logs (waf_alert / waf_block events)."""
import json
import re
import sys
from collections import Counter


def parse_detail(detail):
    out = {}
    for m in re.finditer(r'(\w+)=("[^"]*"|\S+)', detail or ""):
        out[m.group(1)] = m.group(2).strip('"')
    return out


def main(paths):
    events = Counter()
    by_rule = Counter()
    by_sev = Counter()
    by_phase = Counter()
    lines = 0
    for path in paths:
        try:
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"cannot open {path}: {e}", file=sys.stderr)
            continue
        with fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                lines += 1
                ev = obj.get("event", "?")
                events[ev] += 1
                d = parse_detail(obj.get("detail", ""))
                if ev in ("waf_alert", "waf_block", "waf_blocked_response"):
                    rid = d.get("id") or d.get("rule") or "?"
                    sev = d.get("severity", "?")
                    phase = d.get("phase", "response" if "rule" in d else "?")
                    if rid != "?":
                        by_rule[(rid, sev)] += 1
                    by_sev[sev] += 1
                    by_phase[phase] += 1
    print(f"SOC alert summary: {lines} JSON event(s)")
    print("events:  " + ", ".join(f"{k}={v}" for k, v in sorted(events.items())))
    print("severity:" + ", ".join(f" {k}={v}" for k, v in sorted(by_sev.items())))
    print("phase:   " + ", ".join(f"{k}={v}" for k, v in sorted(by_phase.items())))
    print("rules:")
    for (rid, sev), n in sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {rid:<8} {sev:<8} {n}")


if __name__ == "__main__":
    main(sys.argv[1:])
