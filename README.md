# loghound

[![CI](https://github.com/verkstaddev/loghound/actions/workflows/ci.yml/badge.svg)](https://github.com/verkstaddev/loghound/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![License](https://img.shields.io/badge/license-MIT-blue)

**loghound is an offline triage tool for SSH auth logs and web access logs.** It parses raw lines into events, runs 11 detection rules, maps every finding to MITRE ATT&CK, ranks source IPs by risk and writes text, JSON or Markdown incident reports. Standard library only: no dependencies, no network calls, no account.

```text
$ python3 -m loghound analyze examples/auth.log examples/access.log --year 2026
loghound 0.1.0 - log triage report
========================================
input         : examples/auth.log, examples/access.log
events parsed : 53 (auth 24, web 29)  skipped lines: 1
time range    : 2026-12-19 21:14:02 UTC -> 2026-12-19 21:25:40 UTC
findings      : 12 (critical 2, high 5, medium 5, low 0)

FINDINGS
--------
[CRITICAL] LH-AUTH-003  Successful login after failed attempts
  source IP : 203.0.113.45
  user      : root
  events    : 7
  window    : 2026-12-19 21:14:02 UTC -> 2026-12-19 21:17:10 UTC
  MITRE     : T1078 Valid Accounts
  detail    : 6 failed logins from 203.0.113.45 came before a successful login as 'root' at 2026-12-19 21:17:10 UTC. This pattern suggests a compromised account.
  ...
  evidence  :
    - Dec 19 21:14:25 web01 sshd[2109]: Failed password for root from 203.0.113.45 port 51244 ssh2
    - Dec 19 21:14:33 web01 sshd[2111]: Failed password for root from 203.0.113.45 port 51251 ssh2
    - Dec 19 21:17:10 web01 sshd[2152]: Accepted password for root from 203.0.113.45 port 51422 ssh2

[CRITICAL] LH-WEB-007  Sensitive path is publicly accessible
  source IP : 203.0.113.45
  ...
  detail    : 1 request from 203.0.113.45 requested a sensitive path and received HTTP 200. Examples: /.env.

[HIGH] LH-AUTH-001  SSH brute force
  source IP : 203.0.113.45
  user      : root
  events    : 6
  window    : 2026-12-19 21:14:02 UTC -> 2026-12-19 21:14:33 UTC
  MITRE     : T1110 Brute Force
  detail    : 6 failed password logins for existing account 'root' from 203.0.113.45 within 31 seconds (threshold 5 in 10 minutes).
```

## Why it exists

Small incidents usually start in two files: `auth.log` and an access log. The tool answers four questions fast: what happened, from which IP, how bad is it, and what do I do next. Every finding carries a MITRE ATT&CK technique and a concrete recommendation so the output can go straight into a ticket or an incident report.

## Quick start

Requires Python 3.10 or newer. No third-party packages.

```bash
python3 -m loghound rules
python3 -m loghound analyze examples/auth.log examples/access.log --year 2026
python3 -m loghound analyze examples/auth.log --format markdown --out report.md
python3 -m loghound analyze examples/access.log --format json --min-severity high --fail-on high
cat auth.log | python3 -m loghound analyze -
```

`--year` sets the year for syslog timestamps, because syslog lines omit it (default: current UTC year). `pip install .` also installs a `loghound` console command.

## What it detects

| Rule | Severity | Trigger | MITRE ATT&CK |
| --- | --- | --- | --- |
| `LH-AUTH-001` SSH brute force | high | 5+ failed logins for one existing account from one IP in 10 minutes | T1110 Brute Force |
| `LH-AUTH-002` Password spraying | high | one IP fails logins for 5+ different accounts in 30 minutes | T1110.003 Password Spraying |
| `LH-AUTH-003` Successful login after failed attempts | critical | successful SSH login from an IP with 3+ failures in the previous 30 minutes | T1078 Valid Accounts |
| `LH-AUTH-004` Invalid user enumeration | medium | 5+ attempts for non-existent users from one IP in 10 minutes | T1087 Account Discovery |
| `LH-WEB-001` Path traversal attempt | high | `../`, encoded dots or system paths in the request target | T1190 Exploit Public-Facing Application |
| `LH-WEB-002` SQL injection probe | high | SQL payload patterns such as `UNION SELECT`, `' OR '1'='1`, `SLEEP(`, `information_schema` | T1190 Exploit Public-Facing Application |
| `LH-WEB-003` Cross-site scripting probe | medium | `<script>`, `javascript:`, event handlers, `alert(`, `document.cookie` | T1059.007 JavaScript |
| `LH-WEB-004` Vulnerability scanner detected | medium | User-Agent of sqlmap, nikto, nuclei, nmap, gobuster, ffuf, wpscan and similar tools | T1595.002 Vulnerability Scanning |
| `LH-WEB-005` Sensitive file probe | high | requests for `/.env`, `/.git`, `wp-config.php`, dumps, backups, admin panels | T1083 File and Directory Discovery |
| `LH-WEB-006` Directory enumeration | medium | 15+ HTTP 403/404 responses to one IP in 5 minutes | T1595.003 Wordlist Scanning |
| `LH-WEB-007` Sensitive path is publicly accessible | critical | a probe for a sensitive file received HTTP 200 | T1552.001 Unsecured Credentials |

Run `python3 -m loghound rules` for the live list with summaries.

## Architecture

```text
files / stdin
   -> parsers        OpenSSH sshd syslog lines + combined web access logs, timestamps normalized to UTC
   -> Event stream   one record per line: source, kind, time, IP, user, path, method, status, user agent
   -> detectors      sliding time windows per IP + payload signatures on URL-decoded request targets
   -> Findings       rule, severity, evidence lines, MITRE technique, recommendation
   -> risk ranking   per-IP score (low 2, medium 8, high 20, critical 50 per rule) + defanged IOC list
   -> report         text, JSON or Markdown
```

- Evidence is deduplicated and each raw line is capped at 240 characters.
- Source IPs in indicator sections are defanged (`203.0.113[.]45`).
- Risk levels: score 8+ medium, 20+ high, 50+ critical.

## Usage reference

| Flag | Values | Notes |
| --- | --- | --- |
| `--type` | `auto`, `auth`, `web` | default `auto`: detect each line on its own |
| `--format` | `text`, `json`, `markdown` | default `text` |
| `--out FILE` | path | write the report to a file; a one-line status goes to stderr |
| `--min-severity` | `low`, `medium`, `high`, `critical` | hide lower-severity findings |
| `--fail-on SEVERITY` | same values | exit with code 1 when a finding reaches this severity (for CI gates) |
| `--year YYYY` | integer | year for syslog auth lines that omit it |
| `--max-evidence N` | integer 1+ | evidence lines kept per finding (default 3) |

Exit codes: `0` report written, `1` a finding reached `--fail-on`, `2` usage error, unreadable file or no recognized log lines.

## Measured results (bundled examples)

`examples/auth.log` (25 lines, 1 ignored) and `examples/access.log` (29 requests) contain a scripted incident: a root brute force followed by a successful login, a password spray, invalid-user probing, SQL injection, path traversal, an XSS probe, directory enumeration and normal user traffic.

| Check | Result |
| --- | --- |
| Events parsed | 53 (24 auth, 29 web); 1 irrelevant sshd line ignored |
| Findings | 12: 2 critical, 5 high, 5 medium, 0 low |
| Rules fired | 11 of 11 |
| Highest-risk source | `203.0.113.45`: score 188 (critical), 7 findings |
| Tests | 70 tests pass locally on Python 3.12 |
| CI | runs the tests on Python 3.10 and 3.12, lists rules and writes a Markdown report from the examples |

Risk ranking from the same run:

```text
  score  level     source ip (defanged)      findings  rules
    188  critical  203[.]0[.]113[.]45               7  LH-AUTH-001, LH-AUTH-003, LH-WEB-001, LH-WEB-002, LH-WEB-004, LH-WEB-005, LH-WEB-007
     36  high      198[.]51[.]100[.]23               3  LH-AUTH-002, LH-WEB-004, LH-WEB-006
      8  medium    192.0.2.31                       1  LH-WEB-003
      8  medium    192[.]0[.]2[.]77                  1  LH-AUTH-004
```

## Testing

```bash
python3 -m unittest discover -s tests
```

Tests cover both parsers (including timezone and year handling), every rule's trigger, threshold, time window and negative case, IOC defanging, all three report formats and CLI exit codes.

## Limitations

- Detection is pattern and threshold based. Findings are leads for an analyst, not proof of compromise.
- Auth log parsing expects OpenSSH `sshd[pid]:` syslog lines; other lines are counted as skipped.
- Syslog timestamps have no year and no timezone. They are treated as UTC with `--year` (default: current UTC year).
- `--type auto` decides per line; pass `--type auth` or `--type web` to force one format.
- Input files are read into memory and scanning is single-threaded.
- MITRE mappings are heuristic; for example, `.env` exposure maps to T1552.001 Unsecured Credentials.

## Project layout

```text
loghound/
  loghound/     parsers.py, detectors.py, report.py, iocs.py, models.py, cli.py
  tests/        unittest suites for parsers, detectors, reports and the CLI
  examples/     synthetic auth.log and access.log with a scripted incident
  .github/workflows/ci.yml
```

## License

MIT - see [LICENSE](LICENSE).
