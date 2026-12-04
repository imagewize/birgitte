"""Per-request feature extraction for local triage (no LLM in this path)."""

import math
import re
from collections import Counter

KNOWN_METHODS = {"GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}

# Hard scanner signatures — a match alone is enough to be suspicious.
SCANNER_UA_PATTERNS = [
    r"sqlmap",
    r"nikto",
    r"masscan",
    r"nmap(?:\s|/)",
    r"zgrab",
    r"gobuster",
    r"dirbuster",
    r"dirb(?:\s|/)",
    r"wpscan",
    r"acunetix",
    r"nessus",
    r"metasploit",
    r"havij",
    r"wfuzz",
    r"ffuf",
]
# Generic tooling UAs — weak signal only, combine with something else.
TOOL_UA_PATTERNS = [
    r"^curl/",
    r"^wget",
    r"python-requests",
    r"go-http-client",
    r"libwww-perl",
    r"^scrapy",
    r"^okhttp",
]

# Strong path signatures — a match alone is enough to be suspicious.
CRITICAL_PATH_PATTERNS = [
    (r"\.env($|[/?])", "env-file"),
    (r"\.git/", "git-dir"),
    (r"\.svn/", "svn-dir"),
    (r"\.aws/", "aws-creds"),
    (r"\.ssh/", "ssh-dir"),
    (r"wp-config", "wp-config"),
    (r"\.\./|\.\.\\", "path-traversal"),
    (r"etc/passwd", "passwd"),
]
# Mild path signatures — only suspicious in combination with other signals.
MILD_PATH_PATTERNS = [
    (r"wp-login\.php", "wp-login"),
    (r"xmlrpc\.php", "xmlrpc"),
    (r"phpmyadmin", "phpmyadmin"),
    (r"(?:^|/)admin(?:/|$)", "admin-probe"),
    (r"\.php($|[/?])", "php-probe"),
    (r"union[\s+]+select|'?\s*or\s*'1'\s*=\s*'1|<script|%3cscript", "injection"),
]
MILD_PATH_NAMES = tuple(name for _, name in MILD_PATH_PATTERNS)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def request_features(rec: dict) -> dict:
    path = rec.get("path") or ""
    ua = rec.get("ua") or ""
    method = (rec.get("method") or "").upper()
    return {
        "path_entropy": shannon_entropy(path),
        "ua_entropy": shannon_entropy(ua),
        "scanner_ua": any(re.search(p, ua, re.IGNORECASE) for p in SCANNER_UA_PATTERNS),
        "tool_ua": any(re.search(p, ua, re.IGNORECASE) for p in TOOL_UA_PATTERNS),
        "critical_paths": [
            name for pat, name in CRITICAL_PATH_PATTERNS if re.search(pat, path, re.IGNORECASE)
        ],
        "mild_paths": [
            name for pat, name in MILD_PATH_PATTERNS if re.search(pat, path, re.IGNORECASE)
        ],
        "unknown_method": bool(method) and method not in KNOWN_METHODS,
    }
