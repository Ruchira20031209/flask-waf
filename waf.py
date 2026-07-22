"""A small, educational request inspector. It is not a production WAF."""

import re
from datetime import datetime, timezone

from logger_util import log_blocked_request

SQLI_PATTERNS = [
    r"\bUNION\b.*\bSELECT\b",
    r"\bSELECT\b.*\bFROM\b",
    r"\bINSERT\b.*\bINTO\b",
    r"\bUPDATE\b.*\bSET\b",
    r"\bDELETE\b.*\bFROM\b",
    r"\bDROP\b.*\bTABLE\b",
    r"\bOR\b\s+1\s*=\s*1",
    r"--",
    r";",
    r"\bSLEEP\s*\(",
]

XSS_PATTERNS = [
    r"<script\b[^>]*>.*?</script\s*>",
    r"javascript\s*:",
    r"onerror\s*=",
    r"onload\s*=",
    r"<img\b[^>]*\bonerror\s*=.*?>",
    r"<svg\b[^>]*>",
    r"<iframe\b[^>]*>",
    r"<[^>]*\balert\s*\(.*?\)[^>]*>",
]

ALL_PATTERNS = {"SQL Injection": SQLI_PATTERNS, "XSS": XSS_PATTERNS}


def get_request_payload(req):
    """Collect the URL path, query parameters, and form fields for inspection."""
    parts = [req.path]
    parts.extend(f"{key}={value}" for key, value in req.args.items(multi=True))
    parts.extend(f"{key}={value}" for key, value in req.form.items(multi=True))
    return " | ".join(parts)


def check_patterns(payload):
    """Return the first SQL injection or XSS pattern that matches the payload."""
    for attack_type, patterns in ALL_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, payload, re.IGNORECASE | re.DOTALL):
                return {
                    "blocked": True,
                    "reason": attack_type,
                    "matched_pattern": pattern,
                    "payload": payload,
                }
    return {"blocked": False, "reason": None, "matched_pattern": None, "payload": payload}


def inspect_request(req):
    """Inspect a Flask request and write a log entry if it is blocked."""
    result = check_patterns(get_request_payload(req))
    if result["blocked"]:
        log_blocked_request(
            timestamp=datetime.now(timezone.utc).isoformat(),
            ip=req.remote_addr or "unknown",
            method=req.method,
            path=req.path,
            reason=result["reason"],
            matched_pattern=result["matched_pattern"],
            payload=result["payload"],
        )
    return result
