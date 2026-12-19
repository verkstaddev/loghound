"""Shared data models for loghound."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITIES_DESC = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
SEVERITY_WEIGHT = {"low": 2, "medium": 8, "high": 20, "critical": 50}


def severity_at_least(value: str, threshold: str) -> bool:
    """Return True when ``value`` ranks at or above ``threshold``."""
    return SEVERITY_RANK[value] >= SEVERITY_RANK[threshold]


def fmt_ts(value: Optional[datetime]) -> str:
    """Format a UTC timestamp for reports and descriptions."""
    if value is None:
        return "an unknown time"
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class Event:
    """One normalized log line."""

    source: str  # "auth" or "web"
    kind: str  # ssh_failed, ssh_invalid_user, ssh_accepted, web_request
    raw: str
    line_no: int
    timestamp: Optional[datetime] = None
    src_ip: Optional[str] = None
    user: Optional[str] = None
    path: Optional[str] = None
    method: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    file: str = ""


@dataclass
class Finding:
    """One detection matched by one source IP."""

    rule_id: str
    title: str
    severity: str
    technique: str
    technique_name: str
    src_ip: str
    count: int
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    description: str
    recommendation: str
    evidence: list[str] = field(default_factory=list)
    user: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "technique": self.technique,
            "technique_name": self.technique_name,
            "src_ip": self.src_ip,
            "count": self.count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "description": self.description,
            "recommendation": self.recommendation,
            "evidence": list(self.evidence),
        }
        if self.user:
            data["user"] = self.user
        return data
