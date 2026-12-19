import unittest
from datetime import datetime, timezone

from loghound.parsers import parse_auth_line, parse_lines, parse_web_line


class AuthParserTests(unittest.TestCase):
    def test_failed_password(self):
        ev = parse_auth_line(
            "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2",
            1,
            year=2026,
        )
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source, "auth")
        self.assertEqual(ev.kind, "ssh_failed")
        self.assertEqual(ev.user, "root")
        self.assertEqual(ev.src_ip, "203.0.113.45")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 19, 21, 14, 2, tzinfo=timezone.utc))
        self.assertEqual(ev.line_no, 1)

    def test_accepted_publickey_with_single_digit_day(self):
        ev = parse_auth_line(
            "Dec  9 08:00:01 host sshd[7]: Accepted publickey for deploy from 192.0.2.10 port 51022 ssh2",
            year=2026,
        )
        self.assertEqual(ev.kind, "ssh_accepted")
        self.assertEqual(ev.user, "deploy")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 9, 8, 0, 1, tzinfo=timezone.utc))

    def test_failed_password_for_invalid_user(self):
        ev = parse_auth_line(
            "Dec 19 21:16:02 web01 sshd[2140]: Failed password for invalid user test from 192.0.2.77 port 44701 ssh2",
            year=2026,
        )
        self.assertEqual(ev.kind, "ssh_invalid_user")
        self.assertEqual(ev.user, "test")
        self.assertEqual(ev.src_ip, "192.0.2.77")

    def test_standalone_invalid_user_line(self):
        ev = parse_auth_line(
            "Dec 19 21:16:35 web01 sshd[2146]: Invalid user postgres from 192.0.2.77 port 44819",
            year=2026,
        )
        self.assertEqual(ev.kind, "ssh_invalid_user")
        self.assertEqual(ev.user, "postgres")

    def test_irrelevant_sshd_line_is_ignored(self):
        ev = parse_auth_line(
            "Dec 19 21:22:47 web01 sshd[2170]: Connection closed by authenticating user root 203.0.113.99 port 55123 [preauth]",
            year=2026,
        )
        self.assertIsNone(ev)

    def test_non_sshd_and_empty_lines_are_ignored(self):
        self.assertIsNone(parse_auth_line("Dec 19 21:22:47 web01 systemd[1]: Started session.", year=2026))
        self.assertIsNone(parse_auth_line("", year=2026))

    def test_missing_year_defaults_to_current_utc_year(self):
        ev = parse_auth_line(
            "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2"
        )
        self.assertEqual(ev.timestamp.year, datetime.now(timezone.utc).year)


class WebParserTests(unittest.TestCase):
    LINE = (
        '203.0.113.45 - - [19/Dec/2026:21:14:50 +0000] "GET /products?category=1 HTTP/1.1" '
        '500 512 "-" "sqlmap/1.8.4"'
    )

    def test_combined_line(self):
        ev = parse_web_line(self.LINE, 3)
        self.assertEqual(ev.source, "web")
        self.assertEqual(ev.kind, "web_request")
        self.assertEqual(ev.src_ip, "203.0.113.45")
        self.assertEqual(ev.method, "GET")
        self.assertEqual(ev.path, "/products?category=1")
        self.assertEqual(ev.status, 500)
        self.assertEqual(ev.user_agent, "sqlmap/1.8.4")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 19, 21, 14, 50, tzinfo=timezone.utc))
        self.assertEqual(ev.line_no, 3)

    def test_timezone_is_normalized_to_utc(self):
        line = '192.0.2.1 - - [19/Dec/2026:16:00:00 -0500] "GET / HTTP/1.1" 200 10 "-" "curl/8.5.0"'
        ev = parse_web_line(line)
        self.assertEqual(ev.timestamp, datetime(2026, 12, 19, 21, 0, 0, tzinfo=timezone.utc))

    def test_dash_size_and_optional_referer_and_agent(self):
        line = '192.0.2.1 - - [19/Dec/2026:16:00:00 +0000] "HEAD /health HTTP/1.0" 204 -'
        ev = parse_web_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.method, "HEAD")
        self.assertEqual(ev.status, 204)
        self.assertIsNone(ev.user_agent)

    def test_garbage_is_ignored(self):
        self.assertIsNone(parse_web_line("not a log line"))


class ParseLinesTests(unittest.TestCase):
    def test_auto_detects_and_counts_skips(self):
        lines = [
            "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2",
            "",
            "Dec 19 21:22:47 web01 sshd[2170]: Connection closed by authenticating user root 203.0.113.99 port 55123 [preauth]",
            '203.0.113.45 - - [19/Dec/2026:21:14:50 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.5.0"',
            "complete noise",
        ]
        events, skipped = parse_lines(lines, year=2026)
        self.assertEqual([e.source for e in events], ["auth", "web"])
        self.assertEqual(skipped, 2)

    def test_explicit_source_filters_other_lines(self):
        lines = [
            "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2",
            '203.0.113.45 - - [19/Dec/2026:21:14:50 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.5.0"',
        ]
        web_events, skipped = parse_lines(lines, year=2026, source="web")
        self.assertEqual(len(web_events), 1)
        self.assertEqual(web_events[0].source, "web")
        self.assertEqual(skipped, 1)

        auth_events, skipped = parse_lines(lines, year=2026, source="auth")
        self.assertEqual(len(auth_events), 1)
        self.assertEqual(auth_events[0].source, "auth")
        self.assertEqual(skipped, 1)

    def test_file_name_and_line_numbers_are_recorded(self):
        events, _ = parse_lines(
            [
                "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2"
            ],
            year=2026,
            file="examples/auth.log",
        )
        self.assertEqual(events[0].file, "examples/auth.log")
        self.assertEqual(events[0].line_no, 1)


if __name__ == "__main__":
    unittest.main()
