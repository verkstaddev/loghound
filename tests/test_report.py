import json
import unittest
from datetime import datetime, timezone

from loghound.iocs import collect_iocs, defang_ip
from loghound.models import Event, Finding
from loghound.report import (
    build_report,
    render_json,
    render_markdown,
    render_text,
    risk_by_ip,
    risk_level,
    summarize,
)

BASE = datetime(2026, 12, 19, 21, 0, 0, tzinfo=timezone.utc)


def finding(rule_id="LH-AUTH-001", severity="high", ip="203.0.113.45", count=5):
    return Finding(
        rule_id=rule_id,
        title="SSH brute force",
        severity=severity,
        technique="T1110",
        technique_name="Brute Force",
        src_ip=ip,
        count=count,
        first_seen=BASE,
        last_seen=BASE,
        description="5 failed password logins.",
        recommendation="Block the source IP.",
        evidence=["Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2"],
        user="root",
    )


class HelperTests(unittest.TestCase):
    def test_defang_ip(self):
        self.assertEqual(defang_ip("203.0.113.45"), "203[.]0[.]113[.]45")
        self.assertEqual(defang_ip("2001:db8::1"), "[2001:db8::1]")

    def test_collect_iocs_deduplicates_and_sorts(self):
        findings = [finding(ip="203.0.113.45"), finding(rule_id="LH-WEB-003", ip="192.0.2.31"), finding(ip="203.0.113.45")]
        iocs = collect_iocs(findings)
        self.assertEqual(iocs["ips"], ["192.0.2.31", "203.0.113.45"])
        self.assertEqual(iocs["defanged"], ["192[.]0[.]2[.]31", "203[.]0[.]113[.]45"])

    def test_risk_level_thresholds(self):
        self.assertEqual(risk_level(0), "low")
        self.assertEqual(risk_level(7), "low")
        self.assertEqual(risk_level(8), "medium")
        self.assertEqual(risk_level(19), "medium")
        self.assertEqual(risk_level(20), "high")
        self.assertEqual(risk_level(49), "high")
        self.assertEqual(risk_level(50), "critical")

    def test_risk_by_ip_sums_weights_and_ranks(self):
        findings = [
            finding(rule_id="LH-AUTH-003", severity="critical", ip="203.0.113.45"),
            finding(rule_id="LH-AUTH-001", severity="high", ip="203.0.113.45"),
            finding(rule_id="LH-WEB-003", severity="medium", ip="192.0.2.31"),
        ]
        ranked = risk_by_ip(findings)
        self.assertEqual([row["ip"] for row in ranked], ["203.0.113.45", "192.0.2.31"])
        top = ranked[0]
        self.assertEqual(top["score"], 70)
        self.assertEqual(top["level"], "critical")
        self.assertEqual(top["findings"], 2)
        self.assertEqual(top["rules"], ["LH-AUTH-001", "LH-AUTH-003"])
        self.assertEqual(top["defanged"], "203[.]0[.]113[.]45")
        self.assertEqual(ranked[1]["score"], 8)
        self.assertEqual(ranked[1]["level"], "medium")

    def test_summarize_counts_events_and_severities(self):
        events = [
            Event(source="auth", kind="ssh_failed", raw="a", line_no=1, timestamp=BASE, src_ip="203.0.113.45"),
            Event(source="web", kind="web_request", raw="b", line_no=2, timestamp=BASE, src_ip="192.0.2.31"),
            Event(source="web", kind="web_request", raw="c", line_no=3),
        ]
        summary = summarize(events, [finding()], skipped=2)
        self.assertEqual(summary["events"], 3)
        self.assertEqual(summary["events_by_source"], {"auth": 1, "web": 2})
        self.assertEqual(summary["skipped_lines"], 2)
        self.assertEqual(summary["findings"], 1)
        self.assertEqual(
            summary["findings_by_severity"],
            {"critical": 0, "high": 1, "medium": 0, "low": 0},
        )
        self.assertEqual(summary["first_seen"], BASE.isoformat())
        self.assertEqual(summary["last_seen"], BASE.isoformat())

    def test_summarize_without_timestamps(self):
        summary = summarize([Event(source="auth", kind="ssh_failed", raw="a", line_no=1)], [], skipped=0)
        self.assertIsNone(summary["first_seen"])
        self.assertIsNone(summary["last_seen"])


class RenderTests(unittest.TestCase):
    def setUp(self):
        events = [
            Event(source="auth", kind="ssh_failed", raw="raw line one", line_no=1, timestamp=BASE, src_ip="203.0.113.45"),
            Event(source="web", kind="web_request", raw="raw line two", line_no=2, timestamp=BASE, src_ip="203.0.113.45"),
        ]
        self.findings = [finding()]
        self.data = build_report(events, self.findings, skipped=1, inputs=["examples/auth.log"])

    def test_build_report_shape(self):
        self.assertEqual(self.data["tool"], "loghound")
        self.assertEqual(self.data["inputs"], ["examples/auth.log"])
        self.assertEqual(len(self.data["findings"]), 1)
        self.assertEqual(self.data["findings"][0]["rule_id"], "LH-AUTH-001")
        self.assertEqual(self.data["findings"][0]["user"], "root")
        self.assertEqual(self.data["indicators"]["defanged"], ["203[.]0[.]113[.]45"])
        self.assertEqual(self.data["recommended_actions"][0]["rule_id"], "LH-AUTH-001")
        self.assertEqual(self.data["risk_by_ip"][0]["score"], 20)

    def test_recommended_actions_are_deduplicated_per_rule(self):
        findings = [finding(), finding(ip="198.51.100.23")]
        data = build_report([], findings)
        self.assertEqual(len(data["recommended_actions"]), 1)

    def test_render_json_round_trip(self):
        payload = render_json(self.data)
        parsed = json.loads(payload)
        self.assertEqual(parsed["summary"]["events"], 2)
        self.assertEqual(parsed["findings"][0]["title"], "SSH brute force")
        self.assertTrue(payload.endswith("\n"))

    def test_render_text_contains_core_sections(self):
        text = render_text(self.data)
        self.assertIn("loghound 0.1.0 - log triage report", text)
        self.assertIn("events parsed : 2 (auth 1, web 1)  skipped lines: 1", text)
        self.assertIn("[HIGH] LH-AUTH-001  SSH brute force", text)
        self.assertIn("MITRE     : T1110 Brute Force", text)
        self.assertIn("Dec 19 21:14:02 web01 sshd[2101]", text)
        self.assertIn("SOURCE IP RISK RANKING", text)
        self.assertIn("203[.]0[.]113[.]45", text)
        self.assertIn("RECOMMENDED ACTIONS", text)

    def test_render_text_without_findings(self):
        data = build_report([], [])
        text = render_text(data)
        self.assertIn("No findings.", text)
        self.assertNotIn("FINDINGS", text)

    def test_render_markdown_contains_tables_and_details(self):
        markdown = render_markdown(self.data)
        self.assertIn("# Log triage report", markdown)
        self.assertIn("| HIGH | `LH-AUTH-001` | SSH brute force | `203.0.113.45` | 5 | T1110 Brute Force |", markdown)
        self.assertIn("### HIGH - SSH brute force (`LH-AUTH-001`)", markdown)
        self.assertIn("**Account:** `root`", markdown)
        self.assertIn("```text", markdown)
        self.assertIn("## Source IP risk ranking", markdown)
        self.assertIn("`203[.]0[.]113[.]45`", markdown)
        self.assertIn("_Generated by loghound 0.1.0._", markdown)

    def test_render_markdown_without_findings(self):
        markdown = render_markdown(build_report([], []))
        self.assertIn("No findings.", markdown)
        self.assertNotIn("## Findings overview", markdown)


if __name__ == "__main__":
    unittest.main()
