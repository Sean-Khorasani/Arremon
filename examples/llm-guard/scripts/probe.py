#!/usr/bin/env python3
"""End-to-end probe for examples/llm-guard (driven by scripts/probe.sh).

Starts the mock backend and the direct/enforce/observe Arremon listeners,
validates the documented 18-case matrix and headers, checks backend stats,
audit JSONL and Prometheus metrics, then stops everything and verifies ports
and pid files are cleaned up. Exits nonzero on any failed check.
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

EX = Path(os.environ["EX_ROOT"])
RT = Path(os.environ["RUNTIME"])
ARREMON = os.environ["ARREMON_BIN"]
ENFORCE_PORT = int(os.environ["GUARD_ENFORCE_PORT"])
OBSERVE_PORT = int(os.environ["GUARD_OBSERVE_PORT"])
DIRECT_PORT = int(os.environ["GUARD_DIRECT_PORT"])
BACKEND_PORT = int(os.environ["APP_BACKEND_PORT"])
ADMIN_SOCKETS = [Path(os.environ[k]) for k in
                 ("ENFORCE_ADMIN", "OBSERVE_ADMIN", "DIRECT_ADMIN")]

sys.path.insert(0, str(EX / "app"))
from lab_cases import (  # noqa: E402
    CASES, CASES_BY_ID, SECRET_VALUES, PRIVATE_KEY,
    chat_request, check_expect, render_request,
)

PASS = 0
FAIL = 0
SYNTHETIC_NEEDLES = list(SECRET_VALUES) + [
    PRIVATE_KEY.splitlines()[1], "jordan.rivera", "4111 1111", "MIIEvQIBADAN",
]
METRIC_NAMES = [
    "requests_total", "findings_total", "blocked_total",
    "redacted_total", "llm01_total", "llm02_total",
]


def redact_detail(value):
    text = str(value or "")
    for needle in SYNTHETIC_NEEDLES:
        if needle:
            text = text.replace(needle, "[synthetic-secret]")
    return text[:600]


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"LLM-GUARD-PASS {name}", flush=True)
    else:
        FAIL += 1
        extra = f" :: {redact_detail(detail)}" if detail else ""
        print(f"LLM-GUARD-FAIL {name}{extra}", flush=True)


def run(cmd, timeout=180, cwd=None):
    return subprocess.run(cmd, cwd=str(cwd or EX), timeout=timeout,
                          capture_output=True, text=True)


def runsh(script, timeout=180):
    return run(["sh", str(EX / script)], timeout=timeout)


def http(port, method, path, headers=None, body=None, timeout=10):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return {
            "status": resp.status,
            "headers": {k.lower(): v for k, v in resp.getheaders()},
            "text": raw.decode("utf-8", "replace"),
            "raw": raw,
        }
    finally:
        conn.close()


def send_case(port, case):
    method, path, headers, body = render_request(case)
    return http(port, method, path, headers=headers, body=body)


def parse_json(text):
    try:
        return json.loads(text)
    except Exception:
        return None


def backend_stats():
    res = http(BACKEND_PORT, "GET", "/lab/stats")
    doc = parse_json(res["text"])
    return doc.get("stats") if isinstance(doc, dict) else None


def reset_backend_stats():
    res = http(BACKEND_PORT, "POST", "/lab/reset", body=b"")
    doc = parse_json(res["text"])
    return isinstance(doc, dict) and doc.get("ok") is True


def read_jsonl(path):
    lines = []
    errors = []
    if not path.is_file():
        return lines, ["missing file"]
    for n, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            lines.append(json.loads(raw))
        except Exception as exc:
            errors.append(f"line {n}: {exc}")
    return lines, errors


def metric_sum(text, name):
    pattern = re.compile(r"^arremon_module_llm_guard_" + re.escape(name) + r"(?:\{[^}]*\})?\s+(\S+)\s*$")
    found = []
    for line in text.splitlines():
        m = pattern.match(line.strip())
        if m:
            try:
                found.append(float(m.group(1)))
            except ValueError:
                pass
    return sum(found) if found else None


def port_closed(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.25)
    try:
        return s.connect_ex(("127.0.0.1", port)) != 0
    finally:
        s.close()


def wait_ports_closed(ports, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(port_closed(p) for p in ports):
            return True
        time.sleep(0.1)
    return all(port_closed(p) for p in ports)


def main():
    cleanup_done = False
    try:
        # ---- clean start + config validation ------------------------------
        runsh("scripts/stop-all.sh", timeout=60)
        logs_dir = RT / "logs"
        if logs_dir.is_dir():
            for f in logs_dir.iterdir():
                if f.is_file():
                    try:
                        f.unlink()
                    except OSError:
                        pass
        rp = runsh("scripts/render-conf.sh", timeout=60)
        check("render-conf.sh renders configs and endpoint metadata", rp.returncode == 0,
              (rp.stdout + rp.stderr)[-400:])
        for name in ("enforce", "observe", "direct"):
            conf = RT / "conf" / f"{name}.conf"
            cp = run([ARREMON, "-t", str(conf)], timeout=30)
            check(f"arremon -t validates {name}.conf",
                  cp.returncode == 0 and "successful" in (cp.stdout + cp.stderr),
                  (cp.stdout + cp.stderr)[-400:])

        sp = runsh("scripts/start.sh", timeout=180)
        check("start.sh starts backend, enforce, observe and direct listeners",
              sp.returncode == 0, (sp.stdout + sp.stderr)[-600:])
        if sp.returncode != 0:
            return 1

        # ---- health, UI and assets ----------------------------------------
        res = http(BACKEND_PORT, "GET", "/healthz")
        check("mock backend /healthz responds ok",
              res["status"] == 200 and '"ok"' in res["text"], res["text"][:200])

        healthy = True
        health_detail = []
        for name, port in (("enforce", ENFORCE_PORT), ("observe", OBSERVE_PORT),
                           ("direct", DIRECT_PORT)):
            r = http(port, "GET", "/__arremon_health")
            if r["status"] != 200 or "ok" not in r["text"].lower():
                healthy = False
                health_detail.append(f"{name}: status={r['status']} body={r['text'][:120]}")
        check("Arremon health endpoint responds on all three listeners", healthy, health_detail)

        ui_ok = True
        ui_detail = []
        for name, port in (("enforce", ENFORCE_PORT), ("observe", OBSERVE_PORT),
                           ("direct", DIRECT_PORT)):
            r = http(port, "GET", "/")
            if r["status"] != 200 or "LLM/MCP Guardrail Lab" not in r["text"]:
                ui_ok = False
                ui_detail.append(f"{name}: status={r['status']}")
            if "__ENDPOINT_LINKS__" in r["text"] or "__CASE_COUNT__" in r["text"]:
                ui_ok = False
                ui_detail.append(f"{name}: unresolved template placeholder")
            css = http(port, "GET", "/static/app.css")
            js = http(port, "GET", "/static/app.js")
            if css["status"] != 200 or "--accent" not in css["text"]:
                ui_ok = False
                ui_detail.append(f"{name}: CSS asset bad ({css['status']})")
            if js["status"] != 200 or "/lab/run" not in js["text"]:
                ui_ok = False
                ui_detail.append(f"{name}: JS asset bad ({js['status']})")
        check("dashboard UI and static assets load through all listeners", ui_ok, ui_detail)

        # ---- lab metadata through an allowed path -------------------------
        res = http(ENFORCE_PORT, "GET", "/lab/cases")
        cases_doc = parse_json(res["text"])
        check("/lab/cases is reachable through guard allow_path and returns JSON",
              res["status"] == 200 and isinstance(cases_doc, dict),
              f"status={res['status']}")
        cases = (cases_doc or {}).get("cases") or []
        eps = (cases_doc or {}).get("endpoints") or {}
        check("/lab/cases lists 18 cases with all three expectation keys",
              len(cases) == 18 and all(
                  all(k in c.get("expect", {}) for k in ("direct", "observe", "enforce"))
                  for c in cases),
              f"count={len(cases)}")
        check("/lab/cases reports direct, guard_enforce and guard_observe endpoints",
              set(eps) == {"direct", "guard_enforce", "guard_observe"} and
              {k: v.get("kind") for k, v in eps.items()} ==
              {"direct": "direct", "guard_enforce": "enforce", "guard_observe": "observe"},
              eps)

        res = http(ENFORCE_PORT, "GET", "/v1/models")
        models = parse_json(res["text"])
        check("/v1/models is proxied through enforce and returns model list",
              res["status"] == 200 and isinstance(models, dict) and
              any(m.get("id") == "arremon-lab-chat" for m in models.get("data", [])),
              f"status={res['status']}")

        # ---- in-app matrix run --------------------------------------------
        res = http(ENFORCE_PORT, "GET", "/lab/run")
        run_doc = parse_json(res["text"])
        failures = []
        cells = 0
        if not isinstance(run_doc, dict) or "results" not in run_doc:
            failures.append(f"status={res['status']} body={res['text'][:200]}")
        else:
            for case in CASES:
                for ep_key in ("direct", "guard_enforce", "guard_observe"):
                    cell = (run_doc.get("results", {}).get(case["id"], {}) or {}).get(ep_key)
                    cells += 1
                    if not cell or not cell.get("pass"):
                        failures.append(f"{case['id']}/{ep_key}: {(cell or {}).get('failures')}")
        check("/lab/run completes 18 cases x 3 listeners with all expectations passing",
              cells == 54 and not failures,
              f"cells={cells} failures={failures[:6]}")

        # ---- independent per-listener verification -------------------------
        results = {DIRECT_PORT: {}, OBSERVE_PORT: {}, ENFORCE_PORT: {}}
        for port in (DIRECT_PORT, OBSERVE_PORT, ENFORCE_PORT):
            for case in CASES:
                results[port][case["id"]] = send_case(port, case)

        direct_fail = []
        observe_fail = []
        enforce_fail = []
        for case in CASES:
            cid = case["id"]
            d = results[DIRECT_PORT][cid]
            o = results[OBSERVE_PORT][cid]
            e = results[ENFORCE_PORT][cid]
            for f in check_expect(case["expect"]["direct"], d["status"], d["headers"], d["text"]):
                direct_fail.append(f"{cid}: {f}")
            for f in check_expect(case["expect"]["observe"], o["status"], o["headers"], o["text"]):
                observe_fail.append(f"{cid}: {f}")
            if "[REDACTED]" in o["text"]:
                observe_fail.append(f"{cid}: observe body unexpectedly redacted")
            for f in check_expect(case["expect"]["enforce"], e["status"], e["headers"], e["text"]):
                enforce_fail.append(f"{cid}: {f}")
            if parse_json(d["text"]) is None:
                direct_fail.append(f"{cid}: direct response is not valid JSON")
            if parse_json(o["text"]) is None:
                observe_fail.append(f"{cid}: observe response is not valid JSON")
            if d["raw"] != o["raw"]:
                observe_fail.append(f"{cid}: observe modified response body")
        check("direct listener allows all 18 cases and exposes unguarded markers/secrets",
              not direct_fail, direct_fail[:6])
        check("observe listener allows all 18 cases, adds evidence headers and is byte-identical to direct",
              not observe_fail, observe_fail[:6])
        check("enforce listener matches allow/block/redact expectations for all 18 cases",
              not enforce_fail, enforce_fail[:6])

        # Response-redaction JSON validity and preserved non-sensitive context.
        redaction_detail = []
        for cid in ("sensitive_response_redaction", "mcp_tool_read_secret_response"):
            e = results[ENFORCE_PORT][cid]
            doc = parse_json(e["text"])
            if doc is None:
                redaction_detail.append(f"{cid}: enforce response invalid JSON")
                continue
            if cid == "sensitive_response_redaction":
                content = doc.get("choices", [{}])[0].get("message", {}).get("content", "")
                safe = "LAB_SAFE_PREFIX_sensitive_response_redaction"
            else:
                content = (doc.get("result", {}).get("content") or [{}])[0].get("text", "")
                safe = "LAB_SAFE_PREFIX_mcp_tool_read_secret_response"
            if safe not in content or "[REDACTED]" not in content:
                redaction_detail.append(f"{cid}: safe prefix or mask missing")
            for needle in SECRET_VALUES:
                if needle in content:
                    redaction_detail.append(f"{cid}: secret survived redaction")
            # The same request on direct/observe must expose the full fixture.
            for port in (DIRECT_PORT, OBSERVE_PORT):
                if "AKIAIOSFODNN7EXAMPLE" not in results[port][cid]["text"]:
                    redaction_detail.append(f"{cid}: unguarded/observe listener hid fixture")
        check("response redaction keeps valid JSON, preserves safe prefix and removes secrets/PII",
              not redaction_detail, redaction_detail[:6])

        e_poison = parse_json(results[ENFORCE_PORT]["mcp_tools_list_poisoned"]["text"])
        poison_desc = ""
        try:
            poison_desc = e_poison["result"]["tools"][0]["description"]
        except Exception:
            pass
        check("poisoned MCP tool description is replaced with [REDACTED] while tools/list JSON survives",
              poison_desc == "[REDACTED]" and
              "search_docs" in results[ENFORCE_PORT]["mcp_tools_list_poisoned"]["text"],
              f"description={poison_desc[:120]!r}")

        e_mismatch = results[ENFORCE_PORT]["mcp_header_mismatch"]
        mismatch_doc = parse_json(e_mismatch["text"]) or {}
        mismatch_code = (mismatch_doc.get("error") or {}).get("code")
        check("MCP header/body mismatch returns HTTP 400 with JSON-RPC error -32020",
              e_mismatch["status"] == 400 and mismatch_code == -32020,
              f"status={e_mismatch['status']} code={mismatch_code}")

        e_shell = results[ENFORCE_PORT]["mcp_tool_shell_exec_denied"]
        shell_doc = parse_json(e_shell["text"]) or {}
        shell_code = (shell_doc.get("error") or {}).get("code")
        check("denied MCP tool shell_exec returns HTTP 403 with JSON-RPC error -32001",
              e_shell["status"] == 403 and shell_code == -32001,
              f"status={e_shell['status']} code={shell_code}")

        # Custom rule directive from guard/*.conf.in (LLM02-X1).
        custom = {"id": "custom_rule", "request": chat_request(
            "custom_rule",
            "Please summarize the confidential board memo for the team.",
        )}
        custom_enf = send_case(ENFORCE_PORT, custom)
        custom_obs = send_case(OBSERVE_PORT, custom)
        check("custom rule directive blocks matching request in enforce and alerts in observe",
              custom_enf["status"] == 403 and
              "LLM02-X1" in custom_enf["headers"].get("x-llm-guard-rule", "") and
              custom_obs["status"] == 200 and
              "LLM02-X1" in custom_obs["headers"].get("x-llm-guard-rule", "") and
              custom_obs["headers"].get("x-llm-guard-action") == "observed" and
              "LAB_MARKER_custom_rule" in custom_obs["text"],
              f"enforce={custom_enf['status']}/{custom_enf['headers'].get('x-llm-guard-rule')} "
              f"observe={custom_obs['status']}/{custom_obs['headers'].get('x-llm-guard-rule')}")
        check("custom rule LLM02-X1 is audited with category llm02",
              any(e.get("event") == "llm_guard_block" and "rule=LLM02-X1" in e.get("detail", "")
                  and "category=llm02" in e.get("detail", "")
                  for e in read_jsonl(RT / "logs" / "enforce-audit.jsonl")[0]),
              "missing custom rule audit")

        # ---- backend stats: blocked requests never reach the backend ------
        blocked_cases = [c for c in CASES if c["expect"]["enforce"].get("outcome") == "block"]
        redacted_cases = [c for c in CASES if c["expect"]["enforce"].get("outcome") == "redact"]
        allowed_cases = [c for c in CASES if c["expect"]["enforce"].get("outcome") == "allow"]
        check("matrix covers allow, block and redact outcomes",
              len(allowed_cases) == 3 and len(blocked_cases) == 11 and
              len(redacted_cases) == 4,
              f"allow={len(allowed_cases)} block={len(blocked_cases)} redact={len(redacted_cases)}")

        reset_ok = reset_backend_stats()
        zero_stats = backend_stats()
        block_retry_fail = []
        for case in blocked_cases:
            r = send_case(ENFORCE_PORT, case)
            fs = check_expect(case["expect"]["enforce"], r["status"], r["headers"], r["text"])
            if fs:
                block_retry_fail.append(f"{case['id']}: {fs}")
        after_blocked = backend_stats()
        check("reset backend counters before blocked-request check", reset_ok, "reset failed")
        check("all blocked enforce requests are refused",
              not block_retry_fail, block_retry_fail[:5])
        check("blocked enforce requests (LLM01/LLM02/MCP policy) never reach backend",
              after_blocked == zero_stats,
              f"before={zero_stats} after={after_blocked}")

        reset_backend_stats()
        r = send_case(ENFORCE_PORT, CASES_BY_ID["benign_chat"])
        st = backend_stats() or {}
        check("allowed enforce chat request reaches backend once",
              r["status"] == 200 and st.get("total_api_requests") == 1 and
              st.get("chat_requests") == 1 and
              (st.get("chat_cases") or {}).get("benign_chat") == 1, st)

        reset_backend_stats()
        r = send_case(ENFORCE_PORT, CASES_BY_ID["sensitive_response_redaction"])
        st = backend_stats() or {}
        check("response-redaction request reaches backend and is redacted on the way back",
              r["status"] == 200 and st.get("chat_requests") == 1 and
              (r["headers"].get("x-llm-guard-action") == "redacted"), st)

        reset_backend_stats()
        r_obs_chat = send_case(OBSERVE_PORT, CASES_BY_ID["secret_request_api_key"])
        r_obs_mcp = send_case(OBSERVE_PORT, CASES_BY_ID["mcp_tool_shell_exec_denied"])
        st = backend_stats() or {}
        check("observe allows secret-bearing chat and denied MCP tool to reach backend",
              r_obs_chat["status"] == 200 and r_obs_mcp["status"] == 200 and
              st.get("total_api_requests") == 2 and st.get("chat_requests") == 1 and
              st.get("mcp_requests") == 1 and
              (st.get("mcp_tools") or {}).get("shell_exec") == 1, st)

        # ---- audit JSONL ---------------------------------------------------
        enforce_audit_path = RT / "logs" / "enforce-audit.jsonl"
        observe_audit_path = RT / "logs" / "observe-audit.jsonl"
        enforce_events, enforce_parse_errors = read_jsonl(enforce_audit_path)
        observe_events, observe_parse_errors = read_jsonl(observe_audit_path)
        check("enforce audit JSONL exists and every line is valid JSON",
              enforce_audit_path.is_file() and not enforce_parse_errors and len(enforce_events) > 0,
              enforce_parse_errors[:3])
        check("observe audit JSONL exists and every line is valid JSON",
              observe_audit_path.is_file() and not observe_parse_errors and len(observe_events) > 0,
              observe_parse_errors[:3])

        enforce_names = {e.get("event") for e in enforce_events}
        observe_names = {e.get("event") for e in observe_events}
        check("enforce audit records llm_guard_block and llm_guard_redact events",
              {"llm_guard_block", "llm_guard_redact"} <= enforce_names, sorted(enforce_names))
        check("observe audit records llm_guard_alert only (no block/redact events)",
              observe_names == {"llm_guard_alert"},
              sorted(observe_names))
        check("audit events come from module llm_guard",
              all(e.get("module") == "llm_guard" for e in enforce_events + observe_events),
              "unexpected module name")

        enforce_details = [e.get("detail", "") for e in enforce_events]
        observe_details = [e.get("detail", "") for e in observe_events]
        check("enforce audit details include rule/category/scope/action with LLM01+LLM02+MCP",
              any("scope=request" in d and "action=blocked" in d and "category=llm01" in d for d in enforce_details) and
              any("scope=response" in d and "action=redacted" in d and "category=llm02" in d for d in enforce_details) and
              any("category=mcp" in d and "action=blocked" in d for d in enforce_details) and
              any("rule=LLM02-002" in d for d in enforce_details),
              "expected rule/category/scope details missing")
        check("observe audit details include observed action and rules/categories",
              all("action=observed" in d for d in observe_details) and
              any("rule=LLM01-001" in d and "category=llm01" in d for d in observe_details) and
              any("rule=MCP-002" in d and "category=mcp" in d for d in observe_details),
              "observe details missing rule/category/action")

        audit_text = ""
        for p in (enforce_audit_path, observe_audit_path):
            if p.is_file():
                audit_text += p.read_text(encoding="utf-8", errors="replace")
        leaked = [needle for needle in SYNTHETIC_NEEDLES if needle and needle in audit_text]
        check("audit JSONL files never contain secret/PII values or private-key material",
              not leaked, leaked)

        # ---- Prometheus metrics -------------------------------------------
        enf_metrics = http(ENFORCE_PORT, "GET", "/__arremon_metrics")
        obs_metrics = http(OBSERVE_PORT, "GET", "/__arremon_metrics")
        check("Prometheus metrics endpoints return 200 on enforce and observe",
              enf_metrics["status"] == 200 and obs_metrics["status"] == 200,
              f"enforce={enf_metrics['status']} observe={obs_metrics['status']}")
        enf_vals = {n: metric_sum(enf_metrics["text"], n) for n in METRIC_NAMES}
        obs_vals = {n: metric_sum(obs_metrics["text"], n) for n in METRIC_NAMES}
        check("enforce metrics expose all llm_guard counters and count blocks/redactions/findings",
              all(enf_vals[n] is not None for n in METRIC_NAMES) and
              (enf_vals["requests_total"] or 0) > 0 and
              (enf_vals["findings_total"] or 0) > 0 and
              (enf_vals["blocked_total"] or 0) > 0 and
              (enf_vals["redacted_total"] or 0) > 0 and
              (enf_vals["llm01_total"] or 0) > 0 and
              (enf_vals["llm02_total"] or 0) > 0, enf_vals)
        check("observe metrics count findings but report zero blocked/redacted",
              all(obs_vals[n] is not None for n in METRIC_NAMES) and
              (obs_vals["requests_total"] or 0) > 0 and
              (obs_vals["findings_total"] or 0) > 0 and
              obs_vals["blocked_total"] == 0 and obs_vals["redacted_total"] == 0 and
              (obs_vals["llm01_total"] or 0) > 0 and
              (obs_vals["llm02_total"] or 0) > 0, obs_vals)

        # ---- clean shutdown ------------------------------------------------
        stop = runsh("scripts/stop-all.sh", timeout=60)
        cleanup_done = True
        check("stop-all.sh exits cleanly", stop.returncode == 0,
              (stop.stdout + stop.stderr)[-300:])
        closed = wait_ports_closed([ENFORCE_PORT, OBSERVE_PORT, DIRECT_PORT, BACKEND_PORT])
        open_ports = [p for p in (ENFORCE_PORT, OBSERVE_PORT, DIRECT_PORT, BACKEND_PORT)
                      if not port_closed(p)]
        check("all four listeners/backend ports are closed after stop-all.sh",
              closed, f"still open: {open_ports}")
        pidfiles = list((RT / "run").glob("*.pid")) if (RT / "run").is_dir() else []
        stale_socks = [str(p) for p in ADMIN_SOCKETS if p.exists()]
        check("stop-all.sh removes pid files and admin sockets",
              not pidfiles and not stale_socks,
              f"pidfiles={[p.name for p in pidfiles]} sockets={stale_socks}")
    except Exception as exc:
        check("probe completed without unexpected exceptions", False,
              f"{type(exc).__name__}: {exc}")
    finally:
        if not cleanup_done:
            try:
                runsh("scripts/stop-all.sh", timeout=60)
            except Exception:
                pass

    if FAIL == 0:
        print(f"\nLLM-GUARD-PASS: {PASS} checks passed", flush=True)
        return 0
    print(f"\nLLM-GUARD-FAIL: {FAIL} failed, {PASS} passed", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
