"""Report building and rendering: text, JSON and Markdown."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Optional

from . import __version__
from .iocs import collect_iocs, defang_ip
from .models import (
    SEVERITIES_DESC,
    SEVERITY_RANK,
    SEVERITY_WEIGHT,
    Event,
    Finding,
)

_RISK_LEVELS = ((50, "critical"), (20, "high"), (8, "medium"), (0, "low"))
_SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def risk_level(score: int) -> str:
    for threshold, name in _RISK_LEVELS:
        if score >= threshold:
            return name
    return "low"


def risk_by_ip(findings: list[Finding]) -> list[dict[str, Any]]:
    """Score and rank source IPs by the findings that mention them."""
    scores: dict[str, int] = {}
    counts: dict[str, int] = {}
    rules: dict[str, set[str]] = {}
    for finding in findings:
        ip = finding.src_ip
        scores[ip] = scores.get(ip, 0) + SEVERITY_WEIGHT[finding.severity]
        counts[ip] = counts.get(ip, 0) + 1
        rules.setdefault(ip, set()).add(finding.rule_id)
    ranked = [
        {
            "ip": ip,
            "defanged": defang_ip(ip),
            "score": scores[ip],
            "level": risk_level(scores[ip]),
            "findings": counts[ip],
            "rules": sorted(rules[ip]),
        }
        for ip in scores
    ]
    ranked.sort(key=lambda row: (-row["score"], row["ip"]))
    return ranked


def summarize(events: list[Event], findings: list[Finding], skipped: int = 0) -> dict[str, Any]:
    by_source = Counter(event.source for event in events)
    by_severity = {name: 0 for name in SEVERITIES_DESC}
    for finding in findings:
        by_severity[finding.severity] += 1
    stamps = [event.timestamp for event in events if event.timestamp is not None]
    return {
        "events": len(events),
        "events_by_source": {"auth": by_source.get("auth", 0), "web": by_source.get("web", 0)},
        "skipped_lines": skipped,
        "findings": len(findings),
        "findings_by_severity": by_severity,
        "first_seen": min(stamps).isoformat() if stamps else None,
        "last_seen": max(stamps).isoformat() if stamps else None,
    }


def build_report(
    events: list[Event],
    findings: list[Finding],
    *,
    skipped: int = 0,
    inputs: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Build the JSON-serializable report structure shared by every renderer."""
    actions: list[dict[str, str]] = []
    seen_rules: set[str] = set()
    for finding in findings:
        if finding.rule_id in seen_rules:
            continue
        seen_rules.add(finding.rule_id)
        actions.append({"rule_id": finding.rule_id, "action": finding.recommendation})
    return {
        "tool": "loghound",
        "version": __version__,
        "inputs": list(inputs or []),
        "summary": summarize(events, findings, skipped),
        "findings": [finding.to_dict() for finding in findings],
        "risk_by_ip": risk_by_ip(findings),
        "indicators": collect_iocs(findings),
        "recommended_actions": actions,
    }


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2) + "\n"


def _pretty(iso: Optional[str]) -> str:
    if not iso:
        return "-"
    return iso.replace("T", " ")[:19] + " UTC"


def render_text(data: dict[str, Any]) -> str:
    summary = data["summary"]
    sev = summary["findings_by_severity"]
    by_source = summary["events_by_source"]
    out: list[str] = []
    out.append(f"loghound {data['version']} - log triage report")
    out.append("=" * 40)
    if data["inputs"]:
        out.append(f"input         : {', '.join(data['inputs'])}")
    out.append(
        f"events parsed : {summary['events']} (auth {by_source['auth']}, web {by_source['web']})  "
        f"skipped lines: {summary['skipped_lines']}"
    )
    out.append(f"time range    : {_pretty(summary['first_seen'])} -> {_pretty(summary['last_seen'])}")
    out.append(
        f"findings      : {summary['findings']} (critical {sev['critical']}, high {sev['high']}, "
        f"medium {sev['medium']}, low {sev['low']})"
    )
    out.append("")
    if not data["findings"]:
        out.append("No findings. No known attack patterns matched the supplied logs.")
        return "\n".join(out) + "\n"

    out.append("FINDINGS")
    out.append("--------")
    for finding in data["findings"]:
        out.append(f"[{_SEV_LABEL[finding['severity']]}] {finding['rule_id']}  {finding['title']}")
        out.append(f"  source IP : {finding['src_ip']}")
        if finding.get("user"):
            out.append(f"  user      : {finding['user']}")
        out.append(f"  events    : {finding['count']}")
        out.append(
            f"  window    : {_pretty(finding['first_seen'])} -> {_pretty(finding['last_seen'])}"
        )
        out.append(f"  MITRE     : {finding['technique']} {finding['technique_name']}")
        out.append(f"  detail    : {finding['description']}")
        out.append(f"  action    : {finding['recommendation']}")
        if finding["evidence"]:
            out.append("  evidence  :")
            for line in finding["evidence"]:
                out.append(f"    - {line}")
        out.append("")

    out.append("SOURCE IP RISK RANKING")
    out.append("----------------------")
    out.append(f"  {'score':>5}  {'level':<8}  {'source ip (defanged)':<24}  {'findings':>8}  rules")
    for row in data["risk_by_ip"]:
        out.append(
            f"  {row['score']:>5}  {row['level']:<8}  {row['defanged']:<24}  {row['findings']:>8}  "
            f"{', '.join(row['rules'])}"
        )
    out.append("")

    out.append("INDICATORS (DEFANGED)")
    out.append("---------------------")
    for ip in data["indicators"]["defanged"]:
        out.append(f"  {ip}")
    out.append("")

    out.append("RECOMMENDED ACTIONS")
    out.append("-------------------")
    for index, action in enumerate(data["recommended_actions"], start=1):
        out.append(f"  {index}. [{action['rule_id']}] {action['action']}")
    return "\n".join(out) + "\n"


def render_markdown(data: dict[str, Any]) -> str:
    summary = data["summary"]
    sev = summary["findings_by_severity"]
    by_source = summary["events_by_source"]
    lines: list[str] = ["# Log triage report", ""]
    if data["inputs"]:
        lines.append("**Input files:** " + ", ".join(f"`{name}`" for name in data["inputs"]))
        lines.append("")
    lines.extend(
        [
            f"**Events parsed:** {summary['events']} (auth {by_source['auth']}, "
            f"web {by_source['web']}), skipped lines: {summary['skipped_lines']}  ",
            f"**Findings:** {summary['findings']} (critical {sev['critical']}, high {sev['high']}, "
            f"medium {sev['medium']}, low {sev['low']})  ",
            f"**Time range:** {_pretty(summary['first_seen'])} to {_pretty(summary['last_seen'])}",
            "",
        ]
    )

    if not data["findings"]:
        lines.append("No findings. No known attack patterns matched the supplied logs.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings overview",
            "",
            "| Severity | Rule | Detection | Source IP | Events | MITRE ATT&CK |",
            "| --- | --- | --- | --- | ---: | --- |",
        ]
    )
    for finding in data["findings"]:
        lines.append(
            f"| {_SEV_LABEL[finding['severity']]} | `{finding['rule_id']}` | {finding['title']} | "
            f"`{finding['src_ip']}` | {finding['count']} | {finding['technique']} {finding['technique_name']} |"
        )
    lines.append("")

    lines.extend(["## Finding details", ""])
    for finding in data["findings"]:
        lines.append(
            f"### {_SEV_LABEL[finding['severity']]} - {finding['title']} (`{finding['rule_id']}`)"
        )
        lines.append("")
        lines.append(f"- **Source IP:** `{finding['src_ip']}`")
        if finding.get("user"):
            lines.append(f"- **Account:** `{finding['user']}`")
        lines.append(
            f"- **Window:** {_pretty(finding['first_seen'])} to {_pretty(finding['last_seen'])} "
            f"({finding['count']} events)"
        )
        lines.append(f"- **MITRE ATT&CK:** {finding['technique']} {finding['technique_name']}")
        lines.append(f"- **What happened:** {finding['description']}")
        lines.append(f"- **What to do:** {finding['recommendation']}")
        if finding["evidence"]:
            lines.append("- **Evidence:**")
            lines.append("")
            lines.append("```text")
            lines.extend(finding["evidence"])
            lines.append("```")
        lines.append("")

    lines.extend(
        [
            "## Source IP risk ranking",
            "",
            "| Score | Level | Source IP (defanged) | Findings | Rules |",
            "| ---: | --- | --- | ---: | --- |",
        ]
    )
    for row in data["risk_by_ip"]:
        rules = ", ".join(f"`{rule_id}`" for rule_id in row["rules"])
        lines.append(
            f"| {row['score']} | {row['level']} | `{row['defanged']}` | {row['findings']} | {rules} |"
        )
    lines.append("")

    lines.extend(["## Indicators of compromise (defanged)", ""])
    for ip in data["indicators"]["defanged"]:
        lines.append(f"- `{ip}`")
    lines.append("")

    lines.extend(["## Recommended actions", ""])
    for index, action in enumerate(data["recommended_actions"], start=1):
        lines.append(f"{index}. **`{action['rule_id']}`** - {action['action']}")
    lines.append("")
    lines.append(f"_Generated by loghound {data['version']}._")
    return "\n".join(lines) + "\n"
