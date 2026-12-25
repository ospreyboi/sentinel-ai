"""Website sensor ingestion: the request model and the detection rules.

Flow:  website middleware --POST--> /api/ingest/web --> WebRequestIn (validate)
       --> detect() (rules below) --> stored as a security_event --> alert if a rule fired

Everything here is a pure function, so it is easy to read and unit-test
(tests/test_web_ingest.py). The rules are deliberately simple signatures: they catch
noisy, common attacks (scanners, injection probes), not skilled attackers.

| Rule            | Looks at       | Fires when                                              |
|-----------------|----------------|---------------------------------------------------------|
| sqli            | path + query   | SQL injection patterns, e.g. ' OR 1=1--, UNION SELECT   |
| xss             | path + query   | <script, javascript:, onerror=                          |
| path_traversal  | path + query   | ../ sequences (also URL-encoded)                        |
| sensitive_probe | path           | /.env, /.git, wp-admin, phpmyadmin, /etc/passwd, .php   |
| scanner_tool    | user agent     | sqlmap, nikto, nuclei, wpscan, gobuster, masscan, ...   |
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from pydantic import BaseModel, Field, field_validator


class WebRequestIn(BaseModel):
    """One page request, as reported by the website middleware. All fields are untrusted text."""

    site: str = Field(max_length=253)
    method: str = Field(default="GET", max_length=10)
    path: str = Field(default="/", max_length=2048)
    query: str = Field(default="", max_length=2048)
    ip: str = Field(max_length=64)
    country: str | None = Field(default=None, max_length=8)
    user_agent: str = Field(default="", max_length=400)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, v: str) -> str:
        return str(ipaddress.ip_address(v.strip()))  # rejects anything that is not an IP


RULES: dict[str, re.Pattern[str]] = {
    "sqli": re.compile(
        r"('|%27)\s*(or|and)\s+['\d]|\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*(drop|delete|insert)\b"
        r"|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|--\s*$",
        re.IGNORECASE,
    ),
    "xss": re.compile(r"<\s*script|javascript\s*:|on(error|load)\s*=|<\s*svg[^>]*on\w+\s*=", re.IGNORECASE),
    "path_traversal": re.compile(r"\.\./|\.\.\\", re.IGNORECASE),
    "sensitive_probe": re.compile(
        r"/\.env\b|/\.git(/|$)|/wp-(admin|login)|/phpmyadmin|/etc/passwd|\.php$|/\.aws/|/server-status",
        re.IGNORECASE,
    ),
}
SCANNER_UA = re.compile(r"sqlmap|nikto|nuclei|wpscan|gobuster|dirbuster|masscan|zgrab|acunetix|nessus", re.I)


@dataclass(frozen=True)
class Detection:
    rule: str
    evidence: str  # the part of the request that matched (truncated)


def _decode(text: str) -> str:
    """Attackers URL-encode payloads (%27 = '). Decode twice to catch double encoding."""
    return unquote_plus(unquote_plus(text))


def detect(req: WebRequestIn) -> list[Detection]:
    """Return every rule that matches this request (empty list = looks normal)."""
    target = _decode(f"{req.path}?{req.query}" if req.query else req.path)
    found: list[Detection] = []
    for name, pattern in RULES.items():
        if name == "sensitive_probe":
            m = pattern.search(_decode(req.path))
        else:
            m = pattern.search(target)
        if m:
            found.append(Detection(name, m.group(0)[:80]))
    if SCANNER_UA.search(req.user_agent):
        found.append(Detection("scanner_tool", req.user_agent[:80]))
    return found


def request_line(req: WebRequestIn) -> str:
    """Human-readable request, stored in security_events.message (shown to analysts as data)."""
    line = f"{req.method} {req.site}{req.path}"
    return f"{line}?{req.query}"[:1000] if req.query else line[:1000]
