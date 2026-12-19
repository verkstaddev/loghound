"""Detection rules that map log events to findings and MITRE ATT&CK techniques."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional
from urllib.parse import unquote

from .models import SEVERITY_RANK, Event, Finding, fmt_ts

# Time windows and thresholds. They are module constants so tests can read them.
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
BRUTE_FORCE_THRESHOLD = 5
SPRAY_WINDOW = timedelta(minutes=30)
SPRAY_MIN_USERS = 5
SUCCESS_LOOKBACK = timedelta(minutes=30)
SUCCESS_MIN_FAILURES = 3
ENUM_WINDOW = timedelta(minutes=10)
ENUM_THRESHOLD = 5
DIR_ENUM_WINDOW = timedelta(minutes=5)
DIR_ENUM_THRESHOLD = 15
MAX_EVIDENCE = 3

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    technique: str
    technique_name: str
    summary: str
    recommendation: str


RULES: dict[str, Rule] = {
    "LH-AUTH-001": Rule(
        "LH-AUTH-001",
        "SSH brute force",
        "high",
        "T1110",
        "Brute Force",
        "Repeated failed SSH logins for one existing account from a single IP.",
        "Block or rate-limit the source IP (for example with fail2ban), and disable SSH password "
        "authentication in favor of keys.",
    ),
    "LH-AUTH-002": Rule(
        "LH-AUTH-002",
        "Password spraying",
        "high",
        "T1110.003",
        "Password Spraying",
        "One IP tries many different account names within a short period.",
        "Block the source IP, require key-based SSH authentication and check whether any sprayed "
        "account logged in successfully.",
    ),
    "LH-AUTH-003": Rule(
        "LH-AUTH-003",
        "Successful login after failed attempts",
        "critical",
        "T1078",
        "Valid Accounts",
        "An IP logs in successfully soon after several failed attempts.",
        "Treat the account and host as compromised: lock the account, rotate its credentials and "
        "keys, review what the session did and collect evidence before rebuilding.",
    ),
    "LH-AUTH-004": Rule(
        "LH-AUTH-004",
        "Invalid user enumeration",
        "medium",
        "T1087",
        "Account Discovery",
        "Repeated SSH attempts for usernames that do not exist.",
        "Block the source IP. Invalid-user noise is reconnaissance for a later password attack; "
        "keep SSH responses uniform so attackers cannot tell which accounts exist.",
    ),
    "LH-WEB-001": Rule(
        "LH-WEB-001",
        "Path traversal attempt",
        "high",
        "T1190",
        "Exploit Public-Facing Application",
        "Request target contains ../, encoded dots or sensitive system paths.",
        "Block the source IP, confirm the web server and application cannot resolve paths outside "
        "their root, and patch the targeted endpoint.",
    ),
    "LH-WEB-002": Rule(
        "LH-WEB-002",
        "SQL injection probe",
        "high",
        "T1190",
        "Exploit Public-Facing Application",
        "Request target contains common SQL injection payloads.",
        "Block the source IP, review the targeted endpoint for parameterized queries, and check "
        "database logs for successful exploitation.",
    ),
    "LH-WEB-003": Rule(
        "LH-WEB-003",
        "Cross-site scripting probe",
        "medium",
        "T1059.007",
        "JavaScript",
        "Request target contains script tags, event handlers or other script payloads.",
        "Block the source IP, confirm the endpoint output-encodes user input, and check whether "
        "any injected script was stored or executed.",
    ),
    "LH-WEB-004": Rule(
        "LH-WEB-004",
        "Vulnerability scanner detected",
        "medium",
        "T1595.002",
        "Vulnerability Scanning",
        "Requests use the User-Agent of a known attack or scanning tool.",
        "Block or rate-limit the scanner, confirm the scanned paths expose nothing sensitive, and "
        "enable rate limiting on the web tier.",
    ),
    "LH-WEB-005": Rule(
        "LH-WEB-005",
        "Sensitive file probe",
        "high",
        "T1083",
        "File and Directory Discovery",
        "Requests probe for secrets, configuration files, backups or admin panels.",
        "Verify these files are not served. Keep .env, .git and backup files out of the web root "
        "and add them to .gitignore.",
    ),
    "LH-WEB-006": Rule(
        "LH-WEB-006",
        "Directory enumeration",
        "medium",
        "T1595.003",
        "Wordlist Scanning",
        "One IP receives many 404 or 403 responses in a short period.",
        "Block or rate-limit the source IP, return uniform 404 responses and watch 4xx spikes as "
        "early reconnaissance.",
    ),
    "LH-WEB-007": Rule(
        "LH-WEB-007",
        "Sensitive path is publicly accessible",
        "critical",
        "T1552.001",
        "Unsecured Credentials",
        "A probe for a sensitive file returned HTTP 200.",
        "Act now: remove the file from the web root, rotate every credential it contained, and "
        "review access logs for that path.",
    ),
}

# --- web payload signatures -------------------------------------------------

_SQLI_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"union(?:\s+all)?\s+select",
        r"'\s*(?:or|and)\s+'?\d+'?\s*=\s*'?\d+",
        r"'\s*or\s+'[^']*'\s*=\s*'",
        r"\bsleep\(\s*\d+\s*\)",
        r"\bbenchmark\(\s*\d+",
        r"information_schema",
        r"xp_cmdshell",
        r"waitfor\s+delay",
        r";\s*drop\s+table",
        r"'\s*--",
    )
]
_XSS_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"<script\b",
        r"javascript\s*:",
        r"\bon(?:error|load|mouseover|focus)\s*=",
        r"alert\s*\(",
        r"<img[^>]+src\s*=\s*['\"]?x",
        r"document\.cookie",
    )
]
_SCANNER_UA_RE = re.compile(
    r"\b(sqlmap|nikto|nuclei|nmap|masscan|zgrab|gobuster|dirbuster|dirb|ffuf|feroxbuster"
    r"|wpscan|acunetix|nessus|openvas|whatweb|wfuzz|hydra|commix|joomscan|w3af)\b",
    re.IGNORECASE,
)
_SENSITIVE_PATH_RE = re.compile(
    r"^(?:"
    r"/\.env(?:\.|/|$)|/\.git(?:/|$)|/\.svn(?:/|$)|/\.hg(?:/|$)|/\.aws(?:/|$)|/\.ssh(?:/|$)"
    r"|/\.docker(?:/|$)|/\.htpasswd|/\.htaccess|/\.ds_store|/\.git-credentials|/\.npmrc|/\.pypirc"
    r"|/wp-config\.php|/wp-content/debug\.log|/web\.config|/config\.json|/config\.ya?ml"
    r"|/docker-compose\.ya?ml|/phpmyadmin(?:/|$)|/adminer(?:\.php)?/?$|/server-status|/server-info"
    r"|/actuator/(?:env|heapdump|configprops)"
    r"|/backup(?:\.(?:zip|tar|tar\.gz|tgz|sql|bak|7z))?/?$|[^/]*\.(?:sql|bak|old|swp)$"
    r"|/id_rsa|/etc/passwd|/etc/shadow"
    r")"
)


def _decoded(path: Optional[str]) -> str:
    return unquote(path or "")


def _path_only(event: Event) -> str:
    return _decoded(event.path).split("?", 1)[0].lower()


def _looks_like_traversal(event: Event) -> bool:
    decoded = _decoded(event.path).lower()
    raw = (event.path or "").lower()
    if any(
        marker in decoded
        for marker in ("../", "..\\", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/environ")
    ):
        return True
    return "%2e%2e" in raw or "%252e%252e" in raw


def _looks_like_sqli(event: Event) -> bool:
    decoded = _decoded(event.path).lower()
    return any(pattern.search(decoded) for pattern in _SQLI_PATTERNS)


def _looks_like_xss(event: Event) -> bool:
    decoded = _decoded(event.path).lower()
    return any(pattern.search(decoded) for pattern in _XSS_PATTERNS)


def _looks_like_scanner_ua(event: Event) -> bool:
    return bool(event.user_agent and _SCANNER_UA_RE.search(event.user_agent))


def _looks_sensitive(event: Event) -> bool:
    return bool(_SENSITIVE_PATH_RE.search(_path_only(event)))


# --- helpers ----------------------------------------------------------------


def _fmt_span(window: list[Event]) -> str:
    start = window[0].timestamp
    end = window[-1].timestamp
    if start is None or end is None:
        return "an unknown period"
    seconds = (end - start).total_seconds()
    if seconds < 60:
        return f"{int(seconds)} seconds"
    return f"{seconds / 60.0:.1f} minutes"


def _sort_events(events: Iterable[Event]) -> list[Event]:
    return sorted(
        events,
        key=lambda e: (e.timestamp is None, e.timestamp or _EPOCH, e.line_no),
    )


def _evidence_lines(events: Iterable[Event], limit: int) -> list[str]:
    lines: list[str] = []
    for event in events:
        text = event.raw.strip()[:240]
        if text not in lines:
            lines.append(text)
        if len(lines) >= limit:
            break
    return lines


def _densest_window(events: list[Event], span: timedelta) -> list[Event]:
    """Return the slice with the most timestamped events inside ``span``."""
    timed = _sort_events(e for e in events if e.timestamp is not None)
    best: list[Event] = []
    left = 0
    for right, event in enumerate(timed):
        while event.timestamp - timed[left].timestamp > span:  # type: ignore[operator]
            left += 1
        current = timed[left : right + 1]
        if len(current) > len(best):
            best = current
    return best


def _make_finding(
    rule_id: str,
    src_ip: str,
    events: list[Event],
    *,
    description: Optional[str] = None,
    user: Optional[str] = None,
    evidence_events: Optional[Iterable[Event]] = None,
    count: Optional[int] = None,
    max_evidence: int = MAX_EVIDENCE,
) -> Finding:
    rule = RULES[rule_id]
    timed = _sort_events(e for e in events if e.timestamp is not None)
    first = timed[0].timestamp if timed else None
    last = timed[-1].timestamp if timed else None
    evidence_source = _sort_events(evidence_events) if evidence_events is not None else timed
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        technique=rule.technique,
        technique_name=rule.technique_name,
        src_ip=src_ip,
        count=count if count is not None else len(events),
        first_seen=first,
        last_seen=last,
        description=description or rule.summary,
        recommendation=rule.recommendation,
        evidence=_evidence_lines(evidence_source, max_evidence),
        user=user,
    )


def _short(value: str, limit: int = 60) -> str:
    value = " ".join(value.split())
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


# --- auth detections --------------------------------------------------------


def detect_auth(events: list[Event], max_evidence: int = MAX_EVIDENCE) -> list[Finding]:
    """Run every auth-log rule and return its findings."""
    auth = [
        e
        for e in events
        if e.source == "auth"
        and e.src_ip
        and e.timestamp is not None
        and e.kind in ("ssh_failed", "ssh_invalid_user", "ssh_accepted")
    ]
    failed_valid = [e for e in auth if e.kind == "ssh_failed"]
    invalid = [e for e in auth if e.kind == "ssh_invalid_user"]
    accepted = [e for e in auth if e.kind == "ssh_accepted"]
    findings: list[Finding] = []

    # LH-AUTH-001: brute force against one existing account.
    by_ip_user: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in failed_valid:
        by_ip_user[(event.src_ip or "", event.user or "unknown")].append(event)
    for (ip, user), attempts in sorted(by_ip_user.items()):
        window = _densest_window(attempts, BRUTE_FORCE_WINDOW)
        if len(window) >= BRUTE_FORCE_THRESHOLD:
            minutes = int(BRUTE_FORCE_WINDOW.total_seconds() // 60)
            description = (
                f"{len(window)} failed password logins for existing account '{user}' from {ip} "
                f"within {_fmt_span(window)} (threshold {BRUTE_FORCE_THRESHOLD} in {minutes} minutes)."
            )
            findings.append(
                _make_finding(
                    "LH-AUTH-001",
                    ip,
                    window,
                    description=description,
                    user=user,
                    max_evidence=max_evidence,
                )
            )

    # LH-AUTH-002: password spraying across many accounts.
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in failed_valid:
        by_ip[event.src_ip or ""].append(event)
    for ip, attempts in sorted(by_ip.items()):
        window = _densest_window(attempts, SPRAY_WINDOW)
        users = sorted({e.user for e in window if e.user})
        if len(users) >= SPRAY_MIN_USERS:
            shown = ", ".join(users[:6]) + ("..." if len(users) > 6 else "")
            description = (
                f"{len(window)} failed logins for {len(users)} different accounts from {ip} within "
                f"{_fmt_span(window)}: {shown}."
            )
            findings.append(
                _make_finding(
                    "LH-AUTH-002",
                    ip,
                    window,
                    description=description,
                    max_evidence=max_evidence,
                )
            )

    # LH-AUTH-003: successful login shortly after failed attempts.
    all_failed = failed_valid + invalid
    failed_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in all_failed:
        failed_by_ip[event.src_ip or ""].append(event)
    for event in sorted(accepted, key=lambda e: (e.timestamp, e.line_no)):  # type: ignore[arg-type, return-value]
        ip = event.src_ip or ""
        prior = [
            failure
            for failure in failed_by_ip.get(ip, [])
            if event.timestamp - SUCCESS_LOOKBACK <= failure.timestamp <= event.timestamp  # type: ignore[operator]
        ]
        if len(prior) >= SUCCESS_MIN_FAILURES:
            prior.sort(key=lambda e: (e.timestamp, e.line_no))  # type: ignore[arg-type, return-value]
            description = (
                f"{len(prior)} failed logins from {ip} came before a successful login as "
                f"'{event.user}' at {fmt_ts(event.timestamp)}. This pattern suggests a compromised account."
            )
            evidence_events = (
                prior[-(max_evidence - 1) :] + [event] if max_evidence > 1 else [event]
            )
            findings.append(
                _make_finding(
                    "LH-AUTH-003",
                    ip,
                    prior + [event],
                    description=description,
                    user=event.user,
                    evidence_events=evidence_events,
                    count=len(prior) + 1,
                    max_evidence=max_evidence,
                )
            )

    # LH-AUTH-004: invalid user enumeration.
    invalid_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in invalid:
        invalid_by_ip[event.src_ip or ""].append(event)
    for ip, attempts in sorted(invalid_by_ip.items()):
        window = _densest_window(attempts, ENUM_WINDOW)
        if len(window) >= ENUM_THRESHOLD:
            users = sorted({e.user for e in window if e.user})
            shown = ", ".join(users[:6]) + ("..." if len(users) > 6 else "")
            description = (
                f"{len(window)} login attempts for non-existent users from {ip} within "
                f"{_fmt_span(window)}: {shown}."
            )
            findings.append(
                _make_finding(
                    "LH-AUTH-004",
                    ip,
                    window,
                    description=description,
                    max_evidence=max_evidence,
                )
            )

    return findings


# --- web detections ---------------------------------------------------------


def _signature_findings(
    web: list[Event],
    rule_id: str,
    predicate: Callable[[Event], bool],
    phrase: str,
    max_evidence: int,
    sample: Optional[Callable[[Event], str]] = None,
) -> list[Finding]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in web:
        if event.src_ip and predicate(event):
            grouped[event.src_ip].append(event)

    findings: list[Finding] = []
    for ip, matched in sorted(grouped.items()):
        matched = _sort_events(matched)
        examples: list[str] = []
        if sample is not None:
            for event in matched:
                value = sample(event)
                if value and value not in examples:
                    examples.append(value)
                if len(examples) >= 2:
                    break
        noun = "request" if len(matched) == 1 else "requests"
        description = f"{len(matched)} {noun} from {ip} {phrase}."
        if examples:
            description += " Examples: " + ", ".join(examples) + "."
        findings.append(
            _make_finding(rule_id, ip, matched, description=description, max_evidence=max_evidence)
        )
    return findings


def detect_web(events: list[Event], max_evidence: int = MAX_EVIDENCE) -> list[Finding]:
    """Run every web-log rule and return its findings."""
    web = [e for e in events if e.source == "web" and e.src_ip]
    findings: list[Finding] = []

    def path_sample(event: Event) -> str:
        return _short(_decoded(event.path))

    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-001",
            _looks_like_traversal,
            "tried to read files outside the web root",
            max_evidence,
            sample=path_sample,
        )
    )
    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-002",
            _looks_like_sqli,
            "contain SQL injection patterns",
            max_evidence,
            sample=path_sample,
        )
    )
    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-003",
            _looks_like_xss,
            "contain cross-site scripting patterns",
            max_evidence,
            sample=path_sample,
        )
    )
    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-004",
            _looks_like_scanner_ua,
            "used a known attack-tool User-Agent",
            max_evidence,
            sample=lambda event: _short(event.user_agent or "", 50),
        )
    )
    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-005",
            _looks_sensitive,
            "probed for sensitive files, backups or admin panels",
            max_evidence,
            sample=lambda event: _short(_path_only(event)),
        )
    )
    findings.extend(
        _signature_findings(
            web,
            "LH-WEB-007",
            lambda event: _looks_sensitive(event) and event.status == 200,
            "requested a sensitive path and received HTTP 200",
            max_evidence,
            sample=lambda event: _short(_path_only(event)),
        )
    )

    # LH-WEB-006: directory enumeration from 4xx responses.
    not_found = [e for e in web if e.status in (403, 404)]
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in not_found:
        by_ip[event.src_ip or ""].append(event)
    for ip, responses in sorted(by_ip.items()):
        window = _densest_window(responses, DIR_ENUM_WINDOW)
        if len(window) >= DIR_ENUM_THRESHOLD:
            description = (
                f"{len(window)} 'not found' or 'forbidden' responses to {ip} within "
                f"{_fmt_span(window)}, which suggests wordlist-based directory enumeration."
            )
            findings.append(
                _make_finding(
                    "LH-WEB-006", ip, window, description=description, max_evidence=max_evidence
                )
            )

    return findings


def run_detectors(events: list[Event], max_evidence: int = MAX_EVIDENCE) -> list[Finding]:
    """Run all rules and return findings sorted by severity, rule and source IP."""
    findings = detect_auth(events, max_evidence) + detect_web(events, max_evidence)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.src_ip))
    return findings
