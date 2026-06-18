# Subdomain Takeover — Security Testing Analysis

> Defensive security analysis. The goal of this document and the accompanying
> tooling is to help an organization **discover and remediate** dangling DNS
> records that are vulnerable to subdomain takeover before an attacker does.

## 1. What is a subdomain takeover?

A subdomain takeover happens when a DNS record (most commonly a `CNAME`, but also
`A`/`AAAA`, `NS`, or `MX`) points to an external service that is **no longer
controlled by the organization**.

Typical lifecycle of the vulnerability:

1. A team provisions a resource on a third‑party platform — e.g.
   `shop.example.com` → `example-shop.myshopify.com`.
2. The DNS `CNAME` for `shop.example.com` is created to point at the platform.
3. Later, the resource on the platform is deleted/cancelled, but **the DNS
   record is forgotten** ("dangling" record).
4. The platform now serves a "no such app / project not found" page for that
   hostname, and crucially, allows *anyone* to claim that hostname by creating a
   new resource with the same name.
5. An attacker registers the unclaimed name on the platform and now controls
   content served from `shop.example.com`.

## 2. Why it matters (impact)

Because the attacker controls content on a hostname inside your trusted domain:

- **Phishing / brand abuse** — pages look legitimate (valid TLS for the
  subdomain, real corporate domain in the address bar).
- **Cookie theft / session hijacking** — cookies scoped to `.example.com`
  (`Domain=.example.com`) are sent to the attacker‑controlled subdomain.
- **OAuth / SSO redirect abuse** — allow‑listed redirect URIs on a subdomain can
  be used to steal authorization codes/tokens.
- **CORS / trust relationships** — APIs that trust `*.example.com` origins.
- **Content Security Policy bypass** — CSP `script-src *.example.com` becomes an
  attacker‑controlled script source.
- **Malware distribution / SEO poisoning** under a reputable domain.

## 3. Record types that lead to takeover

| Record | Takeover scenario |
| ------ | ----------------- |
| `CNAME` | Points to a deprovisioned SaaS resource (GitHub Pages, S3, Heroku, Azure, etc.). Most common. |
| `A` / `AAAA` | Points to an IP from a cloud provider's pool that has been released and can be re‑allocated to an attacker. |
| `NS` | Delegated to a nameserver/zone that has been deleted at the DNS provider and can be re‑created. |
| `MX` | Points to a mail provider where the domain can be re‑claimed (email interception). |

## 4. How to test for it (methodology)

The detection process is intentionally **passive and non‑destructive**:

1. **Enumerate** the organization's subdomains (CT logs, DNS brute force,
   existing inventory / IaC, etc.). This tool consumes a list you provide.
2. **Resolve** each hostname and capture the full `CNAME` chain and final
   addresses.
3. **Flag dangling records**:
   - `CNAME` resolves to a third‑party service domain, **and**
   - the host either fails to resolve (NXDOMAIN at the end of the chain) or the
     HTTP(S) response body contains a known "unclaimed resource" fingerprint.
4. **Confirm** manually before acting. Fingerprint matching has false positives
   (e.g. legitimate 404 pages). Never "claim" a resource unless you own the
   domain and are authorizing the test.

### Authorization

Only run active testing against assets you own or are explicitly authorized to
test. Subdomain enumeration and HTTP probing touch third‑party infrastructure;
keep request volume reasonable and respect the platforms' terms of service.

## 5. Detection signals used by the tool

For each host the tool reports one of:

- `VULNERABLE` — CNAME points to a fingerprinted service **and** the service
  response matches that service's "unclaimed" fingerprint (or NXDOMAIN on a
  service that is takeover‑prone on NXDOMAIN).
- `POTENTIAL` — CNAME points to a known third‑party service but no definitive
  fingerprint matched (needs manual review).
- `DANGLING_NXDOMAIN` — the CNAME target does not resolve (NXDOMAIN); strong
  indicator regardless of service, requires manual confirmation.
- `OK` — resolves normally with no third‑party/unclaimed indicators.
- `ERROR` — resolution or HTTP probe failed for an unrelated reason.

See [`data/fingerprints.json`](../data/fingerprints.json) for the service
signatures. The list is a non‑exhaustive starting point modeled on the
well‑known community `can-i-take-over-xyz` matrix.

## 6. Remediation

- **Remove the dangling DNS record** as soon as the backing resource is
  decommissioned. This is the single most important control.
- **Decommission in the right order**: delete the DNS record *before or at the
  same time* as releasing the cloud/SaaS resource — never leave the DNS pointing
  at nothing.
- **Inventory & ownership**: maintain a source‑of‑truth (IaC, CMDB) that ties
  every DNS record to an owner and a backing resource.
- **Continuous monitoring**: schedule this kind of scan (e.g. nightly) and alert
  on new `POTENTIAL`/`VULNERABLE`/`DANGLING_NXDOMAIN` findings.
- **Prefer apex/ALIAS at managed providers** that validate ownership, and use
  per‑service domain‑verification where available.
- **Reserve cloud IPs** (e.g. static/BYOIP) for long‑lived `A` records instead
  of ephemeral pool addresses.

## 7. References

- OWASP Web Security Testing Guide — *Test for Subdomain Takeover*
  (WSTG‑CONF‑10).
- EdOverflow et al., *can-i-take-over-xyz* — community fingerprint matrix.
- Detectify Labs — original subdomain takeover research.
