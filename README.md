# Subdomain Takeover — Security Testing Analysis & Detection

Defensive tooling and analysis to help an organization **find and fix** dangling
DNS records that are vulnerable to subdomain takeover — before an attacker
exploits them.

This repository contains:

- [`docs/subdomain-takeover-analysis.md`](docs/subdomain-takeover-analysis.md) —
  a security testing analysis: what subdomain takeover is, its impact, how to
  test for it, and how to remediate.
- [`subdomain_takeover_scan.py`](subdomain_takeover_scan.py) — a reporting-only
  scanner that resolves CNAME chains and matches known "unclaimed resource"
  fingerprints.
- [`data/fingerprints.json`](data/fingerprints.json) — service signatures used
  by the scanner.

## Scope & ethics

This is a **defensive** tool. It only **reports** risk — it never claims,
registers, or modifies any third-party resource. Only run it against hostnames
you own or are explicitly authorized to test. Subdomain enumeration and HTTP
probing touch third-party infrastructure; keep volume reasonable and respect
each platform's terms of service.

## Install

```bash
pip install -r requirements.txt
```

(Requires Python 3.8+ and `dnspython`.)

## Usage

Scan a few hosts directly:

```bash
python3 subdomain_takeover_scan.py shop.example.com docs.example.com
```

Scan a list (one hostname per line; `#` comments allowed):

```bash
python3 subdomain_takeover_scan.py -f hosts.txt --json results.json
```

DNS-only analysis (no HTTP requests):

```bash
python3 subdomain_takeover_scan.py -f hosts.txt --no-probe
```

Show only actionable findings (handy for cron / CI):

```bash
python3 subdomain_takeover_scan.py -f hosts.txt --quiet
```

### Options

| Flag | Description |
| ---- | ----------- |
| `-f, --file` | File with one hostname per line. |
| `--fingerprints` | Path to fingerprints JSON (defaults to `data/fingerprints.json`). |
| `--no-probe` | Skip HTTP(S) probing; DNS analysis only. |
| `--dns-timeout` | DNS query timeout in seconds (default 5). |
| `--http-timeout` | HTTP(S) probe timeout in seconds (default 8). |
| `--workers` | Concurrent workers (default 10). |
| `--json` | Write full results to a JSON file. |
| `--quiet` | Only print actionable findings. |

### Exit codes

- `0` — no actionable findings.
- `1` — at least one `VULNERABLE`, `POTENTIAL`, or `DANGLING_NXDOMAIN` finding
  (use this to fail a CI job or trigger an alert).
- `2` — usage / dependency error.

## Result statuses

| Status | Meaning |
| ------ | ------- |
| `VULNERABLE` | CNAME points to a fingerprinted service and the response matches its "unclaimed" fingerprint (or NXDOMAIN on a takeover-prone service). **Confirm manually, then remediate.** |
| `POTENTIAL` | Points at a known third-party service but no definitive fingerprint matched. Needs review. |
| `DANGLING_NXDOMAIN` | The final CNAME target does not resolve (NXDOMAIN). Strong indicator. |
| `OK` | Resolves with no third-party/unclaimed indicators. |
| `ERROR` | Resolution or probe failed for an unrelated reason. |

> Findings can have false positives (e.g. legitimate 404 pages). Always confirm
> before taking action, and never "claim" a resource you don't own.

## Remediation summary

Remove dangling DNS records as soon as the backing resource is decommissioned,
maintain an owned inventory of DNS records → backing resources, and run this scan
on a schedule. See the
[analysis document](docs/subdomain-takeover-analysis.md#6-remediation) for
details.
