"""Parsers for OpenSSH auth logs and web access logs (combined log format).

Parsed timestamps are normalized to UTC. Syslog auth lines do not carry a
year, so the parser uses the supplied ``year`` (or the current UTC year).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from .models import Event

_AUTH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$"
)
_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+\d+"
)
_INVALID_RE = re.compile(
    r"^(?:Failed\s+\S+\s+for\s+invalid\s+user\s+(?P<user>\S+)"
    r"|Invalid\s+user\s+(?P<user2>\S+))\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)"
)
_FAILED_RE = re.compile(
    r"^Failed\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+\d+"
)
_WEB_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+[^"]*)?"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)(?:\s+\"(?P<referer>[^\"]*)\"\s+\"(?P<ua>[^\"]*)\")?"
)


def _parse_auth_timestamp(raw: str, year: int) -> Optional[datetime]:
    try:
        parsed = datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def parse_auth_line(
    line: str,
    line_no: int = 0,
    *,
    year: Optional[int] = None,
    file: str = "",
) -> Optional[Event]:
    """Parse one sshd syslog line. Return None when the line is not relevant."""
    match = _AUTH_RE.match(line)
    if not match:
        return None
    ts_year = year or datetime.now(timezone.utc).year
    timestamp = _parse_auth_timestamp(match.group("ts"), ts_year)
    message = match.group("msg")

    accepted = _ACCEPTED_RE.match(message)
    if accepted:
        return Event(
            source="auth",
            kind="ssh_accepted",
            raw=line,
            line_no=line_no,
            timestamp=timestamp,
            src_ip=accepted.group("ip"),
            user=accepted.group("user"),
            file=file,
        )

    invalid = _INVALID_RE.match(message)
    if invalid:
        return Event(
            source="auth",
            kind="ssh_invalid_user",
            raw=line,
            line_no=line_no,
            timestamp=timestamp,
            src_ip=invalid.group("ip"),
            user=invalid.group("user") or invalid.group("user2"),
            file=file,
        )

    failed = _FAILED_RE.match(message)
    if failed:
        return Event(
            source="auth",
            kind="ssh_failed",
            raw=line,
            line_no=line_no,
            timestamp=timestamp,
            src_ip=failed.group("ip"),
            user=failed.group("user"),
            file=file,
        )
    return None


def parse_web_line(line: str, line_no: int = 0, *, file: str = "") -> Optional[Event]:
    """Parse one web access log line in combined format."""
    match = _WEB_RE.match(line)
    if not match:
        return None
    try:
        timestamp = datetime.strptime(
            match.group("ts"), "%d/%b/%Y:%H:%M:%S %z"
        ).astimezone(timezone.utc)
    except ValueError:
        timestamp = None
    return Event(
        source="web",
        kind="web_request",
        raw=line,
        line_no=line_no,
        timestamp=timestamp,
        src_ip=match.group("ip"),
        path=match.group("path"),
        method=match.group("method"),
        status=int(match.group("status")),
        user_agent=match.group("ua"),
        file=file,
    )


def parse_line(
    line: str,
    line_no: int = 0,
    *,
    year: Optional[int] = None,
    file: str = "",
) -> Optional[Event]:
    """Auto-detect the log type of one line."""
    event = parse_auth_line(line, line_no, year=year, file=file)
    if event is not None:
        return event
    return parse_web_line(line, line_no, file=file)


def parse_lines(
    lines: Iterable[str],
    *,
    year: Optional[int] = None,
    file: str = "",
    source: str = "auto",
) -> tuple[list[Event], int]:
    """Parse lines and return ``(events, skipped)``.

    ``source`` is one of ``auto``, ``auth`` or ``web``. Blank lines are
    ignored and are not counted as skipped.
    """
    events: list[Event] = []
    skipped = 0
    for line_no, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        if source == "auth":
            event = parse_auth_line(line, line_no, year=year, file=file)
        elif source == "web":
            event = parse_web_line(line, line_no, file=file)
        else:
            event = parse_line(line, line_no, year=year, file=file)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, skipped
