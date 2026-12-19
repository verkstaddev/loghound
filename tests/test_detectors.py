import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from loghound.detectors import (
    RULES,
    detect_auth,
    detect_web,
    run_detectors,
)
from loghound.models import SEVERITIES, Event

BASE = datetime(2026, 12, 19, 21, 0, 0, tzinfo=timezone.utc)


def auth_event(ts, kind, ip, user, line_no=1):
    return Event(
        source="auth",
        kind=kind,
        raw=f"Dec 19 sshd: {kind} {user} from {ip} line {line_no}",
        line_no=line_no,
        timestamp=ts,
        src_ip=ip,
        user=user,
    )


def web_event(ts, ip, path, status=200, ua="Mozilla/5.0", method="GET", line_no=1):
    return Event(
        source="web",
        kind="web_request",
        raw=f'{ip} "{method} {path} HTTP/1.1" {status} "{ua}" line {line_no}',
        line_no=line_no,
        timestamp=ts,
        src_ip=ip,
        path=path,
        method=method,
        status=status,
        user_agent=ua,
    )


def by_rule(findings):
    return {finding.rule_id: finding for finding in findings}


class RuleRegistryTests(unittest.TestCase):
    def test_registry_is_complete_and_valid(self):
        self.assertEqual(len(RULES), 11)
        for rule_id, rule in RULES.items():
            self.assertRegex(rule_id, r"^LH-(AUTH|WEB)-\d{3}$")
            self.assertEqual(rule.rule_id, rule_id)
            self.assertIn(rule.severity, SEVERITIES)
            self.assertTrue(rule.technique.startswith("T"))
            self.assertTrue(rule.recommendation)


class AuthDetectorTests(unittest.TestCase):
    def test_brute_force_threshold_and_fields(self):
        events = [
            auth_event(BASE + timedelta(seconds=i * 10), "ssh_failed", "203.0.113.45", "root", line_no=i + 1)
            for i in range(5)
        ]
        findings = detect_auth(events)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule_id, "LH-AUTH-001")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.src_ip, "203.0.113.45")
        self.assertEqual(finding.user, "root")
        self.assertEqual(finding.count, 5)
        self.assertEqual(finding.technique, "T1110")
        self.assertIn("5 failed password logins", finding.description)
        self.assertEqual(len(finding.evidence), 3)

    def test_brute_force_below_threshold(self):
        events = [
            auth_event(BASE + timedelta(seconds=i * 10), "ssh_failed", "203.0.113.45", "root")
            for i in range(4)
        ]
        self.assertEqual(detect_auth(events), [])

    def test_brute_force_outside_window_is_not_flagged(self):
        events = [
            auth_event(BASE + timedelta(minutes=i * 5), "ssh_failed", "203.0.113.45", "root")
            for i in range(5)
        ]
        # 5 attempts over 20 minutes: any 10-minute window holds at most 3.
        self.assertEqual(detect_auth(events), [])

    def test_brute_force_is_per_account(self):
        events = []
        for i in range(6):
            user = "root" if i % 2 == 0 else "admin"
            events.append(auth_event(BASE + timedelta(seconds=i), "ssh_failed", "203.0.113.45", user))
        self.assertEqual(detect_auth(events), [])

    def test_spraying_distinct_accounts(self):
        users = ["admin", "alice", "bob", "carol", "dave"]
        events = [
            auth_event(BASE + timedelta(seconds=i * 20), "ssh_failed", "198.51.100.23", user, line_no=i + 1)
            for i, user in enumerate(users)
        ]
        findings = by_rule(detect_auth(events))
        self.assertEqual(set(findings), {"LH-AUTH-002"})
        finding = findings["LH-AUTH-002"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.technique, "T1110.003")
        self.assertEqual(finding.count, 5)
        self.assertIn("5 different accounts", finding.description)

    def test_spraying_needs_five_accounts_and_thirty_minute_window(self):
        four = [
            auth_event(BASE, "ssh_failed", "198.51.100.23", user)
            for user in ("admin", "alice", "bob", "carol")
        ]
        self.assertEqual(detect_auth(four), [])
        spread = [
            auth_event(BASE + timedelta(minutes=i * 12), "ssh_failed", "198.51.100.23", user)
            for i, user in enumerate(["admin", "alice", "bob", "carol", "dave"])
        ]
        # Any 30-minute window holds at most 3 of these attempts.
        self.assertEqual(detect_auth(spread), [])

    def test_success_after_failures_is_critical(self):
        events = [
            auth_event(BASE, "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=2), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=4), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=6), "ssh_accepted", "203.0.113.45", "root"),
        ]
        findings = by_rule(detect_auth(events))
        self.assertIn("LH-AUTH-003", findings)
        finding = findings["LH-AUTH-003"]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.user, "root")
        self.assertEqual(finding.count, 4)
        self.assertEqual(finding.technique, "T1078")
        self.assertIn("successful login as 'root'", finding.description)
        self.assertIn("ssh_accepted", finding.evidence[-1])

    def test_success_needs_three_prior_failures_within_lookback(self):
        two = [
            auth_event(BASE, "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=1), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=2), "ssh_accepted", "203.0.113.45", "root"),
        ]
        self.assertEqual(detect_auth(two), [])

        old = [
            auth_event(BASE, "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=1), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=2), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=45), "ssh_accepted", "203.0.113.45", "root"),
        ]
        # The failures are outside the 30-minute lookback, so the login is not flagged.
        self.assertEqual(detect_auth(old), [])

        too_late = [
            auth_event(BASE, "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=1), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=2), "ssh_failed", "203.0.113.45", "root"),
            auth_event(BASE + timedelta(minutes=33), "ssh_accepted", "203.0.113.45", "root"),
        ]
        self.assertEqual(detect_auth(too_late), [])

    def test_success_counts_invalid_user_failures_too(self):
        events = [
            auth_event(BASE, "ssh_invalid_user", "192.0.2.77", "test"),
            auth_event(BASE + timedelta(minutes=1), "ssh_invalid_user", "192.0.2.77", "guest"),
            auth_event(BASE + timedelta(minutes=2), "ssh_invalid_user", "192.0.2.77", "admin"),
            auth_event(BASE + timedelta(minutes=3), "ssh_accepted", "192.0.2.77", "admin"),
        ]
        rules = set(by_rule(detect_auth(events)))
        self.assertEqual(rules, {"LH-AUTH-003"})

    def test_invalid_user_enumeration(self):
        events = [
            auth_event(BASE + timedelta(seconds=i * 30), "ssh_invalid_user", "192.0.2.77", f"user{i}", line_no=i + 1)
            for i in range(5)
        ]
        findings = by_rule(detect_auth(events))
        self.assertEqual(set(findings), {"LH-AUTH-004"})
        finding = findings["LH-AUTH-004"]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.count, 5)
        self.assertEqual(finding.technique, "T1087")

    def test_enumeration_threshold_and_encoding_of_invalid_user(self):
        four = [
            auth_event(BASE + timedelta(seconds=i * 10), "ssh_invalid_user", "192.0.2.77", "test")
            for i in range(4)
        ]
        self.assertEqual(detect_auth(four), [])
        five = four + [auth_event(BASE + timedelta(seconds=60), "ssh_invalid_user", "192.0.2.77", "test")]
        # Five attempts against one non-existent name still count as enumeration.
        self.assertEqual(set(by_rule(detect_auth(five))), {"LH-AUTH-004"})

    def test_events_without_timestamps_are_ignored(self):
        events = [
            Event(source="auth", kind="ssh_failed", raw="x", line_no=i, src_ip="203.0.113.45", user="root")
            for i in range(6)
        ]
        self.assertEqual(detect_auth(events), [])


class WebDetectorTests(unittest.TestCase):
    def test_path_traversal_variants(self):
        paths = [
            "/../../../../etc/passwd",
            "/%2e%2e/%2e%2e/etc/shadow",
            "/files?path=" + quote("..\\..\\windows\\win.ini"),
            "/%252e%252e/secret",
        ]
        events = [
            web_event(BASE + timedelta(seconds=i), "203.0.113.45", path, status=400, line_no=i + 1)
            for i, path in enumerate(paths)
        ]
        findings = by_rule(detect_web(events))
        self.assertEqual(set(findings), {"LH-WEB-001"})
        finding = findings["LH-WEB-001"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.count, 4)
        self.assertEqual(finding.technique, "T1190")

    def test_benign_paths_are_not_flagged(self):
        paths = ["/", "/products?page=2", "/static/app.js", "/search?q=security+headers", "/.gitignore"]
        events = [
            web_event(BASE, "192.0.2.88", path, status=200, line_no=i + 1) for i, path in enumerate(paths)
        ]
        self.assertEqual(detect_web(events), [])

    def test_sql_injection_payloads(self):
        payloads = [
            "/products?category=1" + quote(" UNION SELECT username,password FROM users"),
            "/item?id=" + quote("1' OR '1'='1"),
            "/item?id=" + quote("1; DROP TABLE users"),
            "/item?id=" + quote("1' AND SLEEP(5)--"),
        ]
        events = [
            web_event(BASE + timedelta(seconds=i), "203.0.113.45", path, status=500, line_no=i + 1)
            for i, path in enumerate(payloads)
        ]
        findings = by_rule(detect_web(events))
        self.assertIn("LH-WEB-002", findings)
        finding = findings["LH-WEB-002"]
        self.assertEqual(finding.count, 4)
        self.assertEqual(finding.severity, "high")

    def test_xss_payloads(self):
        script = "/search?q=" + quote("<script>alert(document.cookie)</script>")
        img = "/search?q=" + quote('<img src=x onerror=alert(1)>')
        events = [
            web_event(BASE, "192.0.2.31", script, line_no=1),
            web_event(BASE + timedelta(seconds=5), "192.0.2.31", img, line_no=2),
        ]
        findings = by_rule(detect_web(events))
        self.assertEqual(set(findings), {"LH-WEB-003"})
        self.assertEqual(findings["LH-WEB-003"].count, 2)
        self.assertEqual(findings["LH-WEB-003"].severity, "medium")

    def test_scanner_user_agents(self):
        agents = [
            "sqlmap/1.8.4#stable (https://sqlmap.org)",
            "Mozilla/5.00 (Nikto/2.5.0)",
            "gobuster/3.6",
            "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
        ]
    
    events = [
            web_event(BASE + timedelta(seconds=i), "198.51.100.23", "/", ua=agent, status=404, line_no=i + 1)
            for i, agent in enumerate(agents)
        ]
        findings = by_rule(detect_web(events))
        self.assertIn("LH-WEB-004", findings)
        self.assertEqual(findings["LH-WEB-004"].count, 4)
        self.assertEqual(findings["LH-WEB-004"].technique, "T1595.002")

        browser = web_event(
            BASE,
            "192.0.2.88",
            "/",
            ua="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
        )
        self.assertEqual(detect_web([browser]), [])

    def test_sensitive_file_probes(self):
        paths = ["/.env", "/.env.production", "/.git/config", "/wp-config.php", "/phpmyadmin/", "/backup.sql", "/server-status"]
        events = [
            web_event(BASE + timedelta(seconds=i), "203.0.113.45", path, status=404, line_no=i + 1)
            for i, path in enumerate(paths)
        ]
        findings = by_rule(detect_web(events))
        self.assertEqual(set(findings), {"LH-WEB-005"})
        self.assertEqual(findings["LH-WEB-005"].count, 7)
        self.assertEqual(findings["LH-WEB-005"].severity, "high")

    def test_exposed_sensitive_path_is_critical(self):
        events = [
            web_event(BASE, "203.0.113.45", "/.env", status=200, line_no=1),
            web_event(BASE + timedelta(seconds=5), "203.0.113.45", "/.git/config", status=404, line_no=2),
        ]
        findings = by_rule(detect_web(events))
        self.assertEqual(set(findings), {"LH-WEB-005", "LH-WEB-007"})
        exposure = findings["LH-WEB-007"]
        self.assertEqual(exposure.severity, "critical")
        self.assertEqual(exposure.count, 1)
        self.assertEqual(exposure.technique, "T1552.001")
        self.assertIn("/.env", exposure.description)

    def test_directory_enumeration_threshold(self):
        def burst(count, spread_minutes=2):
            return [
                web_event(
                    BASE + timedelta(seconds=i + (spread_minutes * 60 / max(count - 1, 1))),
                    "198.51.100.23",
                    f"/probe{i}",
                    status=404,
                    ua="curl/8.5.0",
                    line_no=i + 1,
                )
                for i in range(count)
            ]

        self.assertEqual(detect_web(burst(14)), [])
        findings = by_rule(detect_web(burst(15)))
        self.assertEqual(set(findings), {"LH-WEB-006"})
        self.assertEqual(findings["LH-WEB-006"].count, 15)
        self.assertEqual(findings["LH-WEB-006"].severity, "medium")
        self.assertEqual(findings["LH-WEB-006"].technique, "T1595.003")

    def test_directory_enumeration_ignores_successes_and_slow_bursts(self):
        slow = [
            web_event(BASE + timedelta(minutes=i + 2), "198.51.100.23", f"/p{i}", status=404, ua="curl/8.5.0", line_no=i + 1)
            for i in range(15)
        ]
        # One 404 every 2 minutes never reaches 15 inside a 5-minute window.
        self.assertEqual(detect_web(slow), [])
        successes = [
            web_event(BASE + timedelta(seconds=i), "198.51.100.23", f"/p{i}", status=200, ua="curl/8.5.0", line_no=i + 1)
            for i in range(20)
        ]
        self.assertEqual(detect_web(successes), [])

    def test_forbidden_responses_count_towards_enumeration(self):
        events = [
            web_event(BASE + timedelta(seconds=i), "198.51.100.23", f"/p{i}", status=403, ua="curl/8.5.0", line_no=i + 1)
            for i in range(15)
        ]
        self.assertEqual(set(by_rule(detect_web(events))), {"LH-WEB-006"})


class RunDetectorsTests(unittest.TestCase):
    def test_sorted_by_severity_then_rule_then_ip(self):
        events = [
            auth_event(BASE, "ssh_failed", "203.0.113.45", "root", line_no=1),
            auth_event(BASE + timedelta(seconds=5), "ssh_failed", "203.0.113.45", "root", line_no=2),
            auth_event(BASE + timedelta(seconds=10), "ssh_failed", "203.0.113.45", "root", line_no=3),
            auth_event(BASE + timedelta(seconds=15), "ssh_failed", "203.0.113.45", "root", line_no=4),
            auth_event(BASE + timedelta(seconds=20), "ssh_failed", "203.0.113.45", "root", line_no=5),
            auth_event(BASE + timedelta(seconds=30), "ssh_accepted", "203.0.113.45", "root", line_no=6),
            web_event(BASE + timedelta(seconds=40), "192.0.2.31", "/p?q=" + quote("<script>alert(1)</script>"), line_no=7),
        ]
        findings = run_detectors(events)
        self.assertEqual(
            [f.rule_id for f in findings],
            ["LH-AUTH-003", "LH-AUTH-001", "LH-WEB-003"],
        )
        self.assertEqual(findings[0].severity, "critical")

    def test_clean_events_produce_no_findings(self):
        events = [
            auth_event(BASE, "ssh_accepted", "192.0.2.10", "deploy"),
            web_event(BASE, "192.0.2.88", "/", ua="Mozilla/5.0"),
        ]
        self.assertEqual(run_detectors(events), [])


if __name__ == "__main__":
    unittest.main()
