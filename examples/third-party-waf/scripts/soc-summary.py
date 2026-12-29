#!/usr/bin/env python3
"""Summarize ModSecurity + Coraza JSONL audit logs by module, rule and action."""
import json
import re
import sys
from collections import Counter


def detail_fields(detail):
    out = {}
    for key in ("id", "severity", "phase", "status", "blocked", "rule_id", "action"):
        m = re.search(r"\b" + key + r"=(\S+)", detail or "")
        if m:
            out[key] = m.group(1).strip('"')
    msg = re.search(r'\bmsg="([^"]*)"', detail or "") or re.search(r"\bmsg=(.*?)(?:\s+log=|$)", detail or "")
    if msg:
        out["msg"] = msg.group(1).strip()
    return out


def main(paths):
    events = Counter()
    by_module = Counter()
    by_rule = Counter()
    actions = Counter()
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
                mod = obj.get("module", "?")
                events[ev] += 1
                by_module[mod] += 1
                f = detail_fields(obj.get("detail", ""))
                rid = f.get("id") or f.get("rule_id")
                if ev.endswith("_match") and rid:
                    by_rule[(mod, rid, f.get("severity", "?"))] += 1
                elif ev in ("modsecurity", "coraza"):
                    blocked = f.get("blocked", "?")
                    actions[(mod, "block" if blocked == "1" else "detect")] += 1
                    if rid:
                        by_rule[(mod, rid, "intervention")] += 1
    print(f"SOC WAF summary: {lines} JSON event(s)")
    print("events:  " + ", ".join(f"{k}={v}" for k, v in sorted(events.items())))
    print("modules: " + ", ".join(f"{k}={v}" for k, v in sorted(by_module.items())))
    print("actions: " + ", ".join(f"{m}/{a}={n}" for (m, a), n in sorted(actions.items())))
    print("top rules:")
    for (mod, rid, sev), n in by_rule.most_common(25):
        print(f"  {mod:<12} {rid:<8} {sev:<12} {n}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: soc-summary.py <audit.jsonl> [...]", file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1:])
