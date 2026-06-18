#!/usr/bin/env python3
"""Defensive subdomain-takeover detection.

Given a list of hostnames you own (or are authorized to test), this tool
resolves the CNAME chain for each, compares the chain against a set of known
third-party service patterns, and (optionally) probes HTTP(S) for "unclaimed
resource" fingerprints. It REPORTS risk only; it never attempts to claim,
register, or modify any resource.

Usage:
    python3 subdomain_takeover_scan.py -f hosts.txt
    python3 subdomain_takeover_scan.py example.com www.example.com
    python3 subdomain_takeover_scan.py -f hosts.txt --json results.json

Exit code is non-zero if any VULNERABLE / POTENTIAL / DANGLING_NXDOMAIN finding
is produced (useful for CI / scheduled monitoring).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import urllib.request
import ssl
from dataclasses import dataclass, asdict, field
from typing import Optional

try:
    import dns.resolver
    import dns.exception
except ImportError:  # pragma: no cover
    sys.stderr.write(
        "ERROR: dnspython is required. Install it with: pip install dnspython\n"
    )
    sys.exit(2)

DEFAULT_FINGERPRINTS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "fingerprints.json"
)

# Status constants, ordered from most to least severe for sorting/reporting.
STATUS_VULNERABLE = "VULNERABLE"
STATUS_POTENTIAL = "POTENTIAL"
STATUS_DANGLING = "DANGLING_NXDOMAIN"
STATUS_OK = "OK"
STATUS_ERROR = "ERROR"

_SEVERITY = {
    STATUS_VULNERABLE: 0,
    STATUS_DANGLING: 1,
    STATUS_POTENTIAL: 2,
    STATUS_ERROR: 3,
    STATUS_OK: 4,
}

ACTIONABLE = {STATUS_VULNERABLE, STATUS_POTENTIAL, STATUS_DANGLING}


@dataclass
class Finding:
    host: str
    status: str
    service: Optional[str] = None
    cname_chain: list = field(default_factory=list)
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def load_fingerprints(path: str) -> list:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data.get("services", [])


def resolve_cname_chain(host: str, resolver: "dns.resolver.Resolver") -> tuple:
    """Return (chain, terminal_status).

    chain: list of CNAME targets in order.
    terminal_status: 'resolved' | 'nxdomain' | 'no_answer' | 'error:<msg>'.
    """
    chain: list[str] = []
    current = host.rstrip(".")
    seen = set()
    for _ in range(10):  # guard against CNAME loops
        if current in seen:
            return chain, "error:cname_loop"
        seen.add(current)
        try:
            answer = resolver.resolve(current, "CNAME")
        except dns.resolver.NoAnswer:
            # No CNAME: check whether an A/AAAA record exists.
            return chain, _terminal_address_status(current, resolver)
        except dns.resolver.NXDOMAIN:
            return chain, "nxdomain"
        except dns.resolver.NoNameservers:
            return chain, "error:no_nameservers"
        except dns.exception.Timeout:
            return chain, "error:timeout"
        except dns.exception.DNSException as exc:
            return chain, f"error:{exc.__class__.__name__}"
        target = str(answer[0].target).rstrip(".")
        chain.append(target)
        current = target
    return chain, "error:too_many_cnames"


def _terminal_address_status(name: str, resolver: "dns.resolver.Resolver") -> str:
    has_addr = False
    for rtype in ("A", "AAAA"):
        try:
            resolver.resolve(name, rtype)
            has_addr = True
            break
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            return "nxdomain"
        except dns.exception.DNSException:
            continue
    return "resolved" if has_addr else "no_answer"


def match_service(chain: list, services: list) -> Optional[dict]:
    lowered = [c.lower() for c in chain]
    for svc in services:
        for pat in svc.get("cname_patterns", []):
            p = pat.lower()
            if any(p in c for c in lowered):
                return svc
    return None


def http_body(host: str, timeout: float) -> Optional[str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "subdomain-takeover-scan/1.0 (defensive)"}
            )
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.read(65536).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            try:
                return exc.read(65536).decode("utf-8", errors="replace")
            except Exception:
                continue
        except Exception:
            continue
    return None


def assess(
    host: str,
    services: list,
    resolver: "dns.resolver.Resolver",
    http_timeout: float,
    probe: bool,
) -> Finding:
    chain, terminal = resolve_cname_chain(host, resolver)
    svc = match_service(chain, services)

    if terminal == "nxdomain":
        if svc and svc.get("nxdomain_vulnerable"):
            return Finding(host, STATUS_VULNERABLE, svc["service"], chain,
                           "CNAME target is NXDOMAIN on a takeover-prone service.")
        if svc:
            return Finding(host, STATUS_POTENTIAL, svc["service"], chain,
                           "CNAME points at a known service but target is NXDOMAIN.")
        if chain:
            return Finding(host, STATUS_DANGLING, None, chain,
                           "Dangling CNAME: final target does not resolve (NXDOMAIN).")
        return Finding(host, STATUS_ERROR, None, chain, "Host itself is NXDOMAIN.")

    if terminal.startswith("error:"):
        return Finding(host, STATUS_ERROR, svc["service"] if svc else None, chain,
                       f"DNS resolution {terminal}.")

    if not svc:
        return Finding(host, STATUS_OK, None, chain,
                       "Resolves; no third-party takeover-prone service in chain.")

    # CNAME points at a known third-party service that resolves. Probe for the
    # service's "unclaimed" fingerprint before deciding.
    if probe:
        body = http_body(host, http_timeout)
        if body is not None:
            for fp in svc.get("fingerprints", []):
                if fp in body:
                    return Finding(host, STATUS_VULNERABLE, svc["service"], chain,
                                   f"Matched unclaimed-resource fingerprint: {fp!r}")
            return Finding(host, STATUS_POTENTIAL, svc["service"], chain,
                           "Points at known service; no unclaimed fingerprint matched.")
        return Finding(host, STATUS_POTENTIAL, svc["service"], chain,
                       "Points at known service; HTTP probe returned no body.")

    return Finding(host, STATUS_POTENTIAL, svc["service"], chain,
                   "Points at known service (HTTP probing disabled).")


def read_hosts(args) -> list:
    hosts: list[str] = list(args.hosts)
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    hosts.append(line)
    # De-duplicate while preserving order.
    seen, ordered = set(), []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            ordered.append(h)
    return ordered


def build_resolver(timeout: float) -> "dns.resolver.Resolver":
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Defensive subdomain-takeover detection (reporting only).",
    )
    parser.add_argument("hosts", nargs="*", help="Hostnames to scan.")
    parser.add_argument("-f", "--file", help="File with one hostname per line.")
    parser.add_argument("--fingerprints", default=DEFAULT_FINGERPRINTS,
                        help="Path to fingerprints JSON.")
    parser.add_argument("--no-probe", action="store_true",
                        help="Do not make HTTP(S) requests; DNS analysis only.")
    parser.add_argument("--dns-timeout", type=float, default=5.0)
    parser.add_argument("--http-timeout", type=float, default=8.0)
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--json", help="Write full results to this JSON file.")
    parser.add_argument("--quiet", action="store_true",
                        help="Only print actionable findings.")
    args = parser.parse_args(argv)

    hosts = read_hosts(args)
    if not hosts:
        parser.error("No hosts provided. Pass hostnames or use -f/--file.")

    services = load_fingerprints(args.fingerprints)
    resolver = build_resolver(args.dns_timeout)
    probe = not args.no_probe

    findings: list[Finding] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(assess, h, services, resolver, args.http_timeout, probe): h
            for h in hosts
        }
        for fut in concurrent.futures.as_completed(futures):
            findings.append(fut.result())

    findings.sort(key=lambda f: (_SEVERITY.get(f.status, 99), f.host))

    actionable = [f for f in findings if f.status in ACTIONABLE]

    for f in findings:
        if args.quiet and f.status not in ACTIONABLE:
            continue
        chain = " -> ".join(f.cname_chain) if f.cname_chain else "(no CNAME)"
        svc = f" [{f.service}]" if f.service else ""
        print(f"{f.status:<18} {f.host}{svc}\n    chain : {chain}\n    detail: {f.detail}")

    print(
        f"\nScanned {len(findings)} host(s): "
        f"{len(actionable)} actionable, "
        f"{sum(1 for f in findings if f.status == STATUS_OK)} OK, "
        f"{sum(1 for f in findings if f.status == STATUS_ERROR)} error."
    )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([f.as_dict() for f in findings], fh, indent=2)
        print(f"Wrote JSON results to {args.json}")

    return 1 if actionable else 0


if __name__ == "__main__":
    raise SystemExit(main())
