import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from loghound import __version__
from loghound.cli import main
from loghound.detectors import RULES

ROOT = Path(__file__).resolve().parent.parent
AUTH_LOG = ROOT / "examples" / "auth.log"
ACCESS_LOG = ROOT / "examples" / "access.log"


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class VersionAndRulesTests(unittest.TestCase):
    def test_version(self):
        code, out, _ = run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"loghound {__version__}")

    def test_rules_lists_every_rule(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("detection rules (11)", out)
        for rule_id in RULES:
            self.assertIn(rule_id, out)

    def test_help_exits_zero(self):
        code, _, _ = run_cli(["--help"])
        self.assertEqual(code, 0)

    def test_unknown_command_returns_usage_error(self):
        code, _, _ = run_cli(["nope"])
        self.assertEqual(code, 2)


class AnalyzeTests(unittest.TestCase):
    def test_example_logs_json_report(self):
        code, out, _ = run_cli(
            ["analyze", str(AUTH_LOG), str(ACCESS_LOG), "--format", "json", "--year", "2026"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["events"], 53)
        self.assertEqual(data["summary"]["events_by_source"], {"auth": 24, "web": 29})
        self.assertEqual(data["summary"]["skipped_lines"], 1)
        self.assertEqual(data["summary"]["findings"], 12)
        self.assertEqual(
            data["summary"]["findings_by_severity"],
            {"critical": 2, "high": 5, "medium": 5, "low": 0},
        )
        rule_ids = [finding["rule_id"] for finding in data["findings"]]
        self.assertEqual(sorted(set(rule_ids)), sorted(RULES))
        self.assertEqual(len(rule_ids), 12)
        # Findings are sorted with the most severe first.
        self.assertEqual(rule_ids[0], "LH-AUTH-003")
        self.assertEqual(rule_ids[1], "LH-WEB-007")
        # Highest-risk source IP is the brute-force-then-login attacker.
        self.assertEqual(data["risk_by_ip"][0]["ip"], "203.0.113.45")
        self.assertEqual(data["risk_by_ip"][0]["level"], "critical")
        self.assertIn("203[.]0[.]113[.]45", data["indicators"]["defanged"])

    def test_example_logs_text_report(self):
        code, out, _ = run_cli(["analyze", str(AUTH_LOG), str(ACCESS_LOG), "--year", "2026"])
        self.assertEqual(code, 0)
        self.assertIn("loghound 0.1.0 - log triage report", out)
        self.assertIn("findings      : 12 (critical 2, high 5, medium 5, low 0)", out)
        self.assertIn("[CRITICAL] LH-AUTH-003  Successful login after failed attempts", out)
        self.assertIn("SOURCE IP RISK RANKING", out)

    def test_markdown_report_written_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, err = run_cli(
                [
                    "analyze",
                    str(AUTH_LOG),
                    str(ACCESS_LOG),
                    "--format",
                    "markdown",
                    "--out",
                    str(target),
                    "--year",
                    "2026",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn(f"wrote markdown report to {target}", err)
            content = target.read_text(encoding="utf-8")
            self.assertIn("# Log triage report", content)
            self.assertIn("## Recommended actions", content)

    def test_fail_on_high_returns_one(self):
        code, _, _ = run_cli(["analyze", str(AUTH_LOG), "--year", "2026", "--fail-on", "high"])
        self.assertEqual(code, 1)

    def test_fail_on_does_not_trigger_below_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.log"
            clean.write_text(
                "Dec 19 21:18:20 web01 sshd[2160]: Accepted publickey for deploy from 192.0.2.10 port 51022 ssh2\n",
                encoding="utf-8",
            )
            code, out, _ = run_cli(
                ["analyze", str(clean), "--year", "2026", "--fail-on", "low", "--format", "json"]
            )
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["summary"]["findings"], 0)

    def test_min_severity_filters_findings(self):
        code, out, _ = run_cli(
            ["analyze", str(AUTH_LOG), str(ACCESS_LOG), "--year", "2026", "--min-severity", "critical", "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["findings"], 2)
        self.assertEqual(
            data["summary"]["findings_by_severity"],
            {"critical": 2, "high": 0, "medium": 0, "low": 0},
        )
        self.assertTrue(all(f["severity"] == "critical" for f in data["findings"]))

    def test_stdin_input(self):
        sample = (
            "Dec 19 21:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 51221 ssh2\n"
        )
        with mock.patch("sys.stdin", io.StringIO(sample)):
            code, out, _ = run_cli(["analyze", "-", "--year", "2026", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["inputs"], ["<stdin>"])
        self.assertEqual(data["summary"]["events"], 1)

    def test_max_evidence_limits_lines(self):
        code, out, _ = run_cli(
            ["analyze", str(AUTH_LOG), "--year", "2026", "--max-evidence", "1", "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        for finding in data["findings"]:
            self.assertLessEqual(len(finding["evidence"]), 1)

    def test_type_filter_skips_other_sources(self):
        code, out, _ = run_cli(
            ["analyze", str(ACCESS_LOG), "--type", "web", "--year", "2026", "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["events_by_source"], {"auth": 0, "web": 29})
        code, _, err = run_cli(["analyze", str(AUTH_LOG), "--type", "web", "--year", "2026"])
        self.assertEqual(code, 2)
        self.assertIn("no recognized", err)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_returns_two(self):
        code, _, err = run_cli(["analyze", "/no/such/file.log"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_unrecognized_input_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.log"
            junk.write_text("hello world\nanother line\n", encoding="utf-8")
            code, _, err = run_cli(["analyze", str(junk)])
            self.assertEqual(code, 2)
            self.assertIn("no recognized", err)

    def test_invalid_max_evidence_returns_two(self):
        code, _, err = run_cli(["analyze", str(AUTH_LOG), "--max-evidence", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--max-evidence", err)

    def test_invalid_year_returns_two(self):
        code, _, err = run_cli(["analyze", str(AUTH_LOG), "--year", "99"])
        self.assertEqual(code, 2)
        self.assertIn("--year", err)

    def test_unwritable_output_returns_two(self):
        code, _, err = run_cli(
            ["analyze", str(AUTH_LOG), "--year", "2026", "--out", "/no/such/dir/report.txt"]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


if __name__ == "__main__":
    unittest.main()
