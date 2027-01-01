#!/usr/bin/env python3
"""Verify an Arremon audit_log JSONL hash chain.

Each line (written by the core audit writer / module ABI audit_event) has:
  seq        monotonic record number
  prev_hash  previous record's hash ("" for the first record)
  hash       SHA-256(prev_hash || payload_bytes) where payload_bytes is the
             exact line bytes before the trailing ,"hash":"<hex>"} suffix.

Usage: python3 scripts/verify-audit-log.py <audit.jsonl>
Exit 0 on intact chain, 1 on tamper/malformed input.
"""
import hashlib
import json
import sys


def verify(path):
    entries = 0
    prev = ""
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.rstrip(b"\r\n")
            if not line:
                continue
            entries += 1
            if len(line) < 80 or not line.endswith(b"}"):
                return lineno, entries, "record too short or missing closing brace"
            suffix = b',"hash":"' + b"0" * 64 + b'"}'
            if len(line) < len(suffix):
                return lineno, entries, "record too short"
            start = len(line) - len(suffix)
            if line[start:start + 9] != b',"hash":"':
                return lineno, entries, 'missing trailing ,"hash":"<64hex>"}'
            hash_hex = line[start + 9:start + 9 + 64].decode("ascii", "replace")
            if any(c not in "0123456789abcdefABCDEF" for c in hash_hex):
                return lineno, entries, "non-hex hash"
            payload = line[:start]
            try:
                obj = json.loads(line)
            except Exception as exc:
                return lineno, entries, "invalid JSON: %s" % exc
            if not isinstance(obj, dict):
                return lineno, entries, "record is not a JSON object"
            if str(obj.get("seq")) != str(entries):
                return lineno, entries, "non-monotonic seq %r (expected %d)" % (
                    obj.get("seq"), entries)
            if obj.get("prev_hash", "") != prev:
                return lineno, entries, "prev_hash mismatch"
            calc = hashlib.sha256(prev.encode("ascii") + payload).hexdigest()
            if calc.lower() != hash_hex.lower():
                return lineno, entries, "hash mismatch"
            if not obj.get("event"):
                return lineno, entries, "missing event"
            prev = hash_hex.lower()
    return 0, entries, ""


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    bad, entries, why = verify(sys.argv[1])
    if bad:
        print("AUDIT-LOG-FAIL: line %d: %s (%d records checked)" % (bad, why, entries))
        return 1
    print("AUDIT-LOG-OK: %d records, hash chain intact" % entries)
    return 0


if __name__ == "__main__":
    sys.exit(main())
