"""Command line interface for loghound."""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .detectors import RULES, run_detectors
from .models import SEVERITIES, SEVERITY_RANK
from .parsers import parse_lines
from .report import build_report, render_json, render_markdown, render_text

_RENDERERS = {"text": render_text, "markdown": render_markdown, "json": render_json}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghound",
        description="Offline triage for SSH auth logs and web access logs, mapped to MITRE ATT&CK.",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    analyze = sub.add_parser("analyze", help="analyze log files and write a triage report")
    analyze.add_argument("paths", nargs="+", metavar="LOG", help="log file path(s); '-' reads standard input")
    analyze.add_argument(
        "--type",
        choices=("auto", "auth", "web"),
        default="auto",
        help="log type; auto-detect per line by default",
    )
    analyze.add_argument("--format", choices=tuple(_RENDERERS), default="text", help="report format")
    analyze.add_argument("--out", metavar="FILE", help="write the report to FILE instead of standard output")
    analyze.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide lower-severity findings")
    analyze.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help="exit with code 1 when a finding reaches this severity (low|medium|high|critical)",
    )
    analyze.add_argument(
        "--year",
        type=int,
        default=None,
        help="year for syslog timestamps that omit it (default: current UTC year)",
    )
    analyze.add_argument(
        "--max-evidence",
        type=int,
        default=3,
        metavar="N",
        help="maximum evidence lines per finding (default: 3)",
    )

    sub.add_parser("rules", help="list detection rules with their MITRE ATT&CK mapping")
    sub.add_parser("version", help="print the version")
    return parser


def _render_rules() -> str:
    lines = [f"loghound {__version__} - detection rules ({len(RULES)})", ""]
    for rule in RULES.values():
        lines.append(
            f"{rule.rule_id}  {rule.severity:<8}  {rule.technique:<10}  {rule.title}"
        )
        lines.append(f"            {rule.summary}")
    return "\n".join(lines) + "\n"


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # --help or argparse usage errors
        return int(exc.code) if exc.code is not None else 0

    if args.command == "version":
        print(f"loghound {__version__}", file=out)
        return 0
    if args.command == "rules":
        out.write(_render_rules())
        return 0

    if args.max_evidence < 1:
        print("loghound: --max-evidence must be at least 1", file=err)
        return 2
    if args.year is not None and not 1970 <= args.year <= 9999:
        print("loghound: --year must be between 1970 and 9999", file=err)
        return 2

    events = []
    skipped = 0
    inputs: list[str] = []
    for path in args.paths:
        if path == "-":
            text = sys.stdin.read()
            name = "<stdin>"
        else:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                print(f"loghound: cannot read {path}: {exc.strerror or exc}", file=err)
                return 2
            name = path
        file_events, file_skipped = parse_lines(
            text.splitlines(), year=args.year, file=name, source=args.type
        )
        events.extend(file_events)
        skipped += file_skipped
        inputs.append(name)

    if not events:
        print("loghound: no recognized auth or web log lines in the input", file=err)
        return 2

    findings = run_detectors(events, max_evidence=args.max_evidence)
    threshold = SEVERITY_RANK[args.min_severity]
    findings = [finding for finding in findings if SEVERITY_RANK[finding.severity] >= threshold]
    data = build_report(events, findings, skipped=skipped, inputs=inputs)
    text = _RENDERERS[args.format](data)

    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            print(f"loghound: cannot write {args.out}: {exc.strerror or exc}", file=err)
            return 2
        print(
            f"loghound: wrote {args.format} report to {args.out} ({len(findings)} findings)",
            file=err,
        )
    else:
        out.write(text)

    if args.fail_on and any(
        SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[args.fail_on] for finding in findings
    ):
        return 1
    return 0
