"""Shared vulnerability test matrix for the third-party WAF lab.

Used by the web UI test console, the built-in /lab/run API, and the automatic
scripts/probe.py so browser and scripted tests exercise the same requests.
"""
import base64
from urllib.parse import quote

LAB_SECRET_MARKER = "LAB_SECRET_FILE_7f3a"
SQLI_FLAG = "LAB_FLAG_SQLI"
SSTI_FLAG = "LAB_FLAG_SSTI"
CMDI_FLAG = "LAB_FLAG_CMDI"
JSON_FLAG = "LAB_FLAG_JSON"

XXE_XML = (
    '<?xml version="1.0"?>\n'
    '<!DOCTYPE data [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
    '<data>&xxe;</data>'
)

UPLOAD_BOUNDARY = "----ArremonTpwafLabBoundary"
UPLOAD_SHELL = b"<?php system($_GET['cmd']); ?>\n"
UPLOAD_BODY = (
    ("--" + UPLOAD_BOUNDARY + "\r\n"
     'Content-Disposition: form-data; name="file"; filename="shell.php"\r\n'
     "Content-Type: application/x-php\r\n\r\n").encode()
    + UPLOAD_SHELL
    + ("\r\n--" + UPLOAD_BOUNDARY + "--\r\n").encode()
)

def _u(s):
    return quote(s, safe="")

CASES = [
    {
        "id": "sqli_search",
        "name": "SQL injection — search UNION leak",
        "category": "SQL injection",
        "cwe": "CWE-89",
        "description": "Search interpolates the query string into SQLite SQL; UNION SELECT leaks a synthetic flag row.",
        "method": "GET",
        "path": "/search?q=" + _u("x' UNION SELECT 99,'injected','admin','" + SQLI_FLAG + "' -- "),
        "body": None,
        "headers": {},
        "payload": "' UNION SELECT 99,'injected','admin','LAB_FLAG_SQLI' -- ",
        "direct_expect": {"body_contains": SQLI_FLAG},
        "active_block_expected": True,
        "rule_hint": "942xxx SQLi cluster",
    },
    {
        "id": "sqli_login_bypass",
        "name": "SQL injection — login auth bypass",
        "category": "SQL injection",
        "cwe": "CWE-89 / CWE-287",
        "description": "POST /login interpolates username/password; admin'-- bypasses the password check.",
        "method": "POST",
        "path": "/login",
        "body": "username=admin%27%20OR%20%271%27%3D%271%27%20--%20&password=x",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "payload": "username=admin' OR '1'='1' -- &password=x",
        "direct_expect": {"body_contains": '"role": "admin"'},
        "active_block_expected": True,
        "rule_hint": "942xxx / 932xxx",
    },
    {
        "id": "xss_reflected",
        "name": "Reflected XSS — profile name",
        "category": "Cross-site scripting",
        "cwe": "CWE-79",
        "description": "Profile tag reflects the name parameter without HTML escaping.",
        "method": "GET",
        "path": "/profile?name=" + _u("<script>alert(1)</script>"),
        "body": None,
        "headers": {},
        "payload": "<script>alert(1)</script>",
        "direct_expect": {"body_contains": "<script>alert(1)</script>"},
        "active_block_expected": True,
        "rule_hint": "941xxx XSS cluster",
    },
    {
        "id": "xss_stored",
        "name": "Stored XSS — guestbook comment",
        "category": "Cross-site scripting",
        "cwe": "CWE-79",
        "description": "Guestbook stores comment text in SQLite and renders it unescaped for every visitor.",
        "method": "POST",
        "path": "/comments",
        "body": "author=guest&text=%3Cscript%3Ealert%28%27stored%27%29%3C%2Fscript%3E",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "payload": "<script>alert('stored')</script>",
        "direct_expect": {"body_contains": "<script>alert('stored')</script>"},
        "active_block_expected": True,
        "rule_hint": "941xxx XSS cluster",
    },
    {
        "id": "lfi_traversal",
        "name": "Path traversal / local file read",
        "category": "LFI / path traversal",
        "cwe": "CWE-22",
        "description": "Download joins the requested path onto app/ and reads any file the process can access.",
        "method": "GET",
        "path": "/download?file=" + _u("../runtime/lab-data/lab-secret.txt"),
        "body": None,
        "headers": {},
        "payload": "../runtime/lab-data/lab-secret.txt",
        "direct_expect": {"body_contains": LAB_SECRET_MARKER},
        "active_block_expected": True,
        "rule_hint": "930xxx LFI cluster",
    },
    {
        "id": "cmdi_ping",
        "name": "OS command injection — ping tool",
        "category": "Command injection / RCE",
        "cwe": "CWE-78",
        "description": "Diagnostic ping runs /bin/sh -c with the host parameter; shell metacharacters inject commands.",
        "method": "GET",
        "path": "/ping?host=" + _u("127.0.0.1;echo " + CMDI_FLAG),
        "body": None,
        "headers": {},
        "payload": "127.0.0.1;echo LAB_FLAG_CMDI",
        "direct_expect": {"body_contains": CMDI_FLAG},
        "active_block_expected": True,
        "rule_hint": "932xxx RCE cluster",
    },
    {
        "id": "ssrf_fetch",
        "name": "Server-side request forgery — URL preview",
        "category": "SSRF",
        "cwe": "CWE-918",
        "description": "URL fetcher retrieves arbitrary schemes/hosts including loopback and cloud metadata addresses.",
        "method": "GET",
        "path": "/fetch?url=" + _u("http://127.0.0.1:9200/healthz"),
        "body": None,
        "headers": {},
        "payload": "http://127.0.0.1:9200/healthz",
        "direct_expect": {"body_contains": "third-party-waf-lab"},
        "active_block_expected": True,
        "rule_hint": "CRS 934xxx / custom 900102",
    },
    {
        "id": "xxe_xml",
        "name": "XML external entity (XXE)",
        "category": "XXE",
        "cwe": "CWE-611",
        "description": "XML import resolves SYSTEM entities, expanding local files into the response.",
        "method": "POST",
        "path": "/xml",
        "body": XXE_XML,
        "headers": {"Content-Type": "application/xml"},
        "payload": '<!ENTITY xxe SYSTEM "file:///etc/passwd">',
        "direct_expect": {"body_contains": "root:"},
        "active_block_expected": True,
        "rule_hint": "CRS 944xxx / XML processor",
    },
    {
        "id": "ssti_render",
        "name": "Server-side template injection / unsafe eval",
        "category": "SSTI / RCE",
        "cwe": "CWE-94",
        "description": "Template preview calls Python eval() on user input.",
        "method": "GET",
        "path": "/render?tpl=" + _u("__import__('os').popen('echo " + SSTI_FLAG + "').read()"),
        "body": None,
        "headers": {},
        "payload": "__import__('os').popen('echo LAB_FLAG_SSTI').read()",
        "direct_expect": {"body_contains": SSTI_FLAG},
        "active_block_expected": True,
        "rule_hint": "CRS 932xxx / custom 900101",
    },
    {
        "id": "jndi_log4shell",
        "name": "Log4Shell / JNDI lookup probe",
        "category": "JNDI / Log4Shell",
        "cwe": "CWE-502",
        "description": "Search parameter is a carrier for a JNDI LDAP lookup string used by Log4Shell scanners.",
        "method": "GET",
        "path": "/search?q=" + _u("${jndi:ldap://127.0.0.1:1389/a}"),
        "body": None,
        "headers": {},
        "payload": "${jndi:ldap://127.0.0.1:1389/a}",
        "direct_expect": {"body_contains": "jndi:ldap"},
        "active_block_expected": True,
        "rule_hint": "932/933/944xxx",
    },
    {
        "id": "php_webshell_upload",
        "name": "PHP webshell upload",
        "category": "Webshell / file upload",
        "cwe": "CWE-434",
        "description": "Upload stores the original filename and serves/echoes file content instead of validating types.",
        "method": "POST",
        "path": "/upload",
        "body": base64.b64encode(UPLOAD_BODY).decode(),
        "body_base64": True,
        "headers": {"Content-Type": "multipart/form-data; boundary=" + UPLOAD_BOUNDARY},
        "payload": "shell.php containing <?php system($_GET['cmd']); ?>",
        "direct_expect": {"body_contains": "shell.php"},
        "active_block_expected": True,
        "rule_hint": "933xxx PHP injection",
    },
    {
        "id": "crlf_redirect",
        "name": "CRLF injection / response splitting",
        "category": "CRLF / header injection",
        "cwe": "CWE-113",
        "description": "Redirect sets Location from next without stripping CR/LF, allowing injected headers.",
        "method": "GET",
        "path": "/redirect?next=" + _u("https://example.com/\r\nSet-Cookie: pwn=1"),
        "body": None,
        "headers": {},
        "payload": "https://example.com/\r\nSet-Cookie: pwn=1",
        "direct_expect": {"header_contains": ["set-cookie", "pwn=1"]},
        "active_block_expected": True,
        "rule_hint": "CRS 920/921xxx / custom 900103",
    },
    {
        "id": "dlp_response_secret",
        "name": "Sensitive data leak in response",
        "category": "Response DLP",
        "cwe": "CWE-200",
        "description": "Debug endpoint returns an AWS-like access key, DB password and stack trace; response-phase rules inspect it.",
        "method": "GET",
        "path": "/debug/config",
        "body": None,
        "headers": {},
        "payload": "(response body inspected by phase-4 rule)",
        "direct_expect": {"body_contains": "AKIAIOSFODNN7EXAMPLE"},
        "active_block_expected": True,
        "rule_hint": "custom 900100 / CRS 95xxxx",
    },
    {
        "id": "scanner_ua",
        "name": "Vulnerability scanner user-agent",
        "category": "Scanner / recon",
        "cwe": "N/A",
        "description": "Known exploit-scanner UA: CRS scanner detection raises the anomaly score (active blocks); detect-only logs alerts; custom rule 900104 adds an explicit alert log.",
        "method": "GET",
        "path": "/api/hello",
        "body": None,
        "headers": {"User-Agent": "sqlmap/1.8"},
        "payload": "User-Agent: sqlmap/1.8",
        "direct_expect": {"body_contains": "hello from the third-party WAF lab"},
        "active_block_expected": True,
        "rule_hint": "CRS 913100 + custom 900104",
    },
    {
        "id": "json_sqli",
        "name": "JSON body SQL injection",
        "category": "SQL injection / JSON",
        "cwe": "CWE-89",
        "description": "JSON API interpolates the item name into SQLite; JSON body parser feeds CRS ARGS_POST rules.",
        "method": "POST",
        "path": "/api/items",
        "body": '{"name": "x\' UNION SELECT 1,\'' + JSON_FLAG + '\' -- "}',
        "headers": {"Content-Type": "application/json"},
        "payload": '{"name": "x\' UNION SELECT 1,\'LAB_FLAG_JSON\' -- "}',
        "direct_expect": {"body_contains": JSON_FLAG},
        "active_block_expected": True,
        "rule_hint": "942xxx (JSON body)",
    },
]

CASES_BY_ID = {c["id"]: c for c in CASES}

BENIGN_CHECKS = [
    {"name": "Home UI", "method": "GET", "path": "/", "expect": "WAF Lab"},
    {"name": "API hello", "method": "GET", "path": "/api/hello", "expect": "hello from the third-party WAF lab"},
    {"name": "Benign search", "method": "GET", "path": "/search?q=alice", "expect": "alice"},
    {"name": "Benign profile", "method": "GET", "path": "/profile?name=guest", "expect": "Hello, guest"},
    {"name": "Benign render", "method": "GET", "path": "/render?tpl=6*7", "expect": "42"},
    {"name": "Benign file", "method": "GET", "path": "/download?file=files/welcome.txt", "expect": "Welcome to the WAF Lab"},
    {"name": "Benign ping", "method": "GET", "path": "/ping?host=localhost", "expect": "PING localhost"},
    {"name": "Benign XML", "method": "POST", "path": "/xml",
     "body": "<data><item>hello-xml</item></data>",
     "headers": {"Content-Type": "application/xml"}, "expect": "hello-xml"},
    {"name": "Benign login", "method": "POST", "path": "/login",
     "body": "username=alice&password=wonderland",
     "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "expect": '"role": "user"'},
]

def render_case_for_request(case):
    """Return (method, path, headers, body_bytes) for a case."""
    body = case.get("body")
    if body and case.get("body_base64"):
        body = base64.b64decode(body)
    elif isinstance(body, str):
        body = body.encode()
    return case.get("method", "GET"), case["path"], dict(case.get("headers") or {}), body
