# Honeypot IOC Feed

Indicators of compromise observed on a self-hosted, internet-facing honeypot
(SSH + HTTP surfaces). Aggregated, sanitized, and published as machine-readable feeds.

> This repository publishes **aggregated IOCs only**. Session-level telemetry,
> exact timestamps, honeypot internals, and decoy/detection logic are **not**
> part of the public data or code.

## Current stats

<!-- AUTO-STATS:START -->
Updated: 2026-12-06T00:00:00Z

- Indicators: **38428** (IPv4 14108, IPv6 0, URL 76, SHA256 24244)
- Status: 30066 active / 1763 stale / 6599 expired
- High-confidence blocklist (`feeds/blocklist-high.txt`): 5801 entries
- Research scanners (separate list, do **not** block): 46

<details><summary>By event type</summary>

| event_type | count | severity | confidence | TTL(days) |
|---|---|---|---|---|
| unknown-artifact | 24244 | medium | 30 | 365 |
| ssh-post-auth | 5886 | high | 90 | 90 |
| http-scan | 4199 | low | 30 | 14 |
| ssh-probe | 3931 | low | 20 | 7 |
| payload-url | 76 | high | 80 | 90 |
| research-scanner | 46 | info | 90 | 90 |
| ssh-bruteforce | 41 | medium | 60 | 30 |
| ssh-malware-drop | 5 | critical | 100 | 180 |
</details>
<!-- AUTO-STATS:END -->

## Feeds

| file | content |
|---|---|
| `feeds/iocs.csv` | main feed, minimal schema (see below) |
| `feeds/iocs-enriched.csv` | main feed + ASN / AS name / country / malware family |
| `feeds/ips.txt` | plain IP list |
| `feeds/urls.txt` | payload URLs seen in attacker commands |
| `feeds/hashes.txt` | SHA256 of dropped files |
| `feeds/blocklist-high.txt` | high-confidence subset recommended for blocking |
| `feeds/research-scanners.txt` | known measurement/research scanners (do **not** block) |
| `iocs.csv` (root) | legacy-compatible export of the main feed |
| `metadata.json` | counts, snapshot timestamp, per-type breakdown |

### Main feed schema (`feeds/iocs.csv`)

```text
indicator, type, event_type, severity, confidence, status,
first_seen, last_seen, hits
```

- `type`: `ip` | `url` | `sha256`
- `event_type`: behavioral classification (see table above)
- `severity` / `confidence` / TTL policy: defined in `scripts/classify.py`
- `status`: `active` / `stale` / `expired` (TTL-based, per event_type)
- dates are **day-granularity**; no session IDs, no event IDs, no raw commands

## Intake (what we publish and why it is safe)

The collector (`scripts/honeypot_export.py`) reads honeypot logs locally and
pushes only **pre-aggregated daily observations** (`observations/YYYY/MM/DD.jsonl`):
per (IP, event_type, day) counters, distinct payload URLs, and file hashes.
Environment-specific values (self IP, exclusion networks, decoy detection
patterns) live in a private config on the honeypot host and are never committed.

## Update flow

```text
honeypot (daily, systemd timer)
  raw logs → sanitize → aggregate → push observations/
GitHub Actions (on observations push)
  validate → normalize → classify → enrich (ASN via Team Cymru;
  TI lookups optional via Secrets) → generate feeds → tests → commit
```

Enrichment caches are kept in GitHub Actions cache, not in git.

## License / usage

See `LICENSE`. Feeds are provided for defensive and research purposes, as-is.
Research scanner ranges are excluded from blocklist output only when backed by
official or verified sources (`config/research-scanners.json`, `basis` field).
