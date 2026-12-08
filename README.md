# pplt-tracker-audit

> **Paying to Be Watched: How Hidden Trackers Eat Rwandans' Mobile Data**  
> Swafiyah Wanjiru Gichuki & Ange Kimberly Mukeshimana

A Playwright-based script that audits third-party tracker traffic on Rwandan websites under three consent conditions:

| Condition | Description |
|-----------|-------------|
| `Initial_Load` | No consent interaction - raw page load |
| `Rejected` | All non-essential cookies rejected |
| `Accepted` | All cookies accepted |

For each (URL × condition) pair the script saves:
- A **HAR archive** (`tracker_results/hars/`)
- A **JSON summary** with byte counts, tracker share %, and per-request logs (`tracker_results/logs/`)

---

## Requirements

- **Python ≥ 3.9**
- Playwright for Python

---

## Installation

```bash
# 1. Install Python dependencies
pip install playwright

# 2. Download the Chromium browser binary
playwright install chromium
```

---

## How to run

### Full measurement run

Runs all sites in `sites.json` across all three consent conditions and saves results to `tracker_results_v2/`:

```bash
python tracker_measurement.py
```

### Validate banner detection only

To test the CMP banner detection logic against the fixture HTML files in `tests/cmp_fixtures/` without launching a real browser or making network requests:

```bash
python probe_single.py --validate-banner
```

### Single-site probe

To run a quick one-site measurement and inspect the output:

```bash
python probe_single.py https://www.example.com
```

---

## Quick start (pilot URLs)

The four original pilot URLs are configured in `main()`:

```
https://www.igihe.com
https://www.newtimes.co.rw
https://irembo.gov.rw
https://www.bk.rw
```

Results land in `tracker_results/` (created automatically).

---

## Tracker detection lists

Detection uses two sources merged at runtime:

### 1. EasyPrivacy (pinned snapshot)

Path: `data/blocklists_pinned/easyprivacy_domains.txt`  
Captured: **23 Nov 2026 22:25 UTC**  
Rule count: 43 562  
SHA-256: `9A004D4AF9CFA6E494E3EAE4EFBEA5FAA217C449C145D968EC105B15C82D9588`

The pinned file is committed to this repo so results are reproducible. To update it, replace the file and re-run.

### 2. DuckDuckGo Tracker Radar

Path: `data/domains/` (not committed -- 46 876 JSON files, ~674 MB)

Download from: <https://github.com/duckduckgo/tracker-radar>

Place the per-domain JSON files under `data/domains/` before running. The directory is listed in `.gitignore` due to its size.

---

## Script overview

| Function | Purpose |
|----------|---------|
| `extract_etld_plus_one(url)` | Strips URL to eTLD+1 for domain comparison |
| `is_third_party_tracker(req_url, page_domain)` | Checks request against known tracker domain list |
| `handle_consent_banner(page, action)` | Clicks Reject/Accept on OneTrust, Cookiebot, and common CMP banners |
| `record_website_traffic(url, condition)` | Core audit function - launches browser, records HAR, computes metrics |
| `main()` | Runs all (URL × condition) combinations sequentially |

---

## Output fields (per JSON summary)

```
total_bytes                   — all bytes received on the page
tracker_bytes                 — bytes from known third-party tracker domains
tracker_share_pct             — tracker_bytes / total_bytes × 100
post_reload_tracker_share_pct — same, but only for traffic after consent interaction
```

---

## Excluded data

Raw HAR captures and vantage-point metadata files are excluded from this repository via `.gitignore` (combined size ~5 GB). They are available on request from the authors.

---

## License

MIT
