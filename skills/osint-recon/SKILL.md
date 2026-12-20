---
name: osint-recon
description: Open-source intelligence - passive asset discovery, certificate transparency, dorking, code and breach exposure, without touching the target.
---

# OSINT Recon

Passive first: nothing here should send traffic to the target.

## Organizations and domains
- Root domains: `amass enum -passive -d example.com`,
  `subfinder -d example.com -all`, `assetfinder --subs-only example.com`.
- Certificate transparency: `curl "https://crt.sh/?q=%25.example.com&output=json"`,
  `tlsx` / `certspotter`.
- DNS history: SecurityTrails, ViewDNS, `dig` for TXT/SPF/MX/DMARC records.
- IP ranges and ASN: `whois -h whois.radb.net`, bgp.he.net, `asnmap`.
- Favicon / technology pivots: Shodan `http.favicon.hash:<mmh3>`,
  Censys certificate queries.

## Human and code exposure
- Emails and names: `theHarvester -d example.com -b all`, Hunter, LinkedIn
  (respect terms of service).
- Usernames: `sherlock <handle>`, `whatsmyname`.
- Code and secrets: GitHub dorks (`org:example "password"`,
  `"AKIA" org:example`), `gitleaks` on cloned repos (authorized), GitLab search.
- Breach data: HIBP domain search (`haveibeenpwned.com/DomainSearch`) with a key,
  DeHashed (paid) - only for authorized analysis.

## Cloud and infrastructure hints
- S3/GCS/Azure blob naming guesses (`company-backup`, `company-prod`), then a
  read-only listing check (see the cloud skill).
- Jenkins/Grafana/Kibana shodan queries, `http.title:"Dashboard"`.

## Record
- `insert_assets` every discovered domain/subdomain/service (no active probing
  from here - enrichment resolves them when the platform does it).
- `record_fact` with the source of each discovery (crt.sh, shodan, github).
- Keep a table: selector -> finding -> confidence.
