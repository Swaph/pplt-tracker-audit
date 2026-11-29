"""
Playwright Web Tracker & Network Traffic Measurement Script
Project: Paying to Be Watched: How Hidden Trackers Eat Rwandans' Mobile Data
Authors: Swafiyah Wanjiru Gichuki & Ange Kimberly Mukeshimana
"""
# tracker_measurement.py
# Measures network traffic before/after consent on Rwandan websites

import argparse
import asyncio
import csv
import json
import logging
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import tldextract
import urllib.request

from playwright.async_api import async_playwright, Page, Response, BrowserContext

# ---------------------------------------------------------------------------
# Logging — configured after CLI args are parsed so we know the output dir.
# A module-level logger is used throughout; handlers are added in main().
# ---------------------------------------------------------------------------
log = logging.getLogger("tracker")

# ---------------------------------------------------------------------------
# Pricing data — hardcoded as of 11 November 2026
# Sources: mtn.co.rw, airtel.rw, RURA Q1 2026 tariff bulletin
# ---------------------------------------------------------------------------
PRICE_PROFILES: Dict[str, float] = {
    # --- MTN Rwanda ---
    "mtn_daily_1500mb":    0.33,  # 1.5 GB / 24hr / 500 RWF (standard)
    "mtn_segmented_daily": 0.20,  # 1.5 GB / 24hr / 300 RWF (eligibility-dependent)
    "mtn_monthly_30gb":    0.33,  # 30 GB / 30 days / 10,000 RWF

    # --- Airtel Rwanda ---
    "airtel_daily_1gb":    0.20,  # 1 GB / 24hr / 200 RWF
    "airtel_48hr_3500mb":  0.14,  # 3.5 GB / 48hr / 500 RWF
    "airtel_smarta_30gb":  0.10,  # 30 GB (1 GB/day) / 30 days / 3,000 RWF
    "airtel_combo_60gb":   0.08,  # 60 GB (2 GB/day) / 30 days / 5,000 RWF
    "airtel_monthly_30gb": 0.33,  # 30 GB / 30 days / 10,000 RWF

    # --- RURA Regulatory Averages (Q1 2026) ---
    "rura_mtn_inbundle":   0.85,  # RURA Q1 2026 effective average
    "rura_airtel_inbundle": 0.23, # RURA Q1 2026 effective average

    # --- Out-of-bundle (reference only, not used in main cost calc) ---
    "mtn_out_of_bundle":  10.00,  # RURA Q1 2026
    "airtel_out_of_bundle": 5.00, # RURA Q1 2026
}

# Four reporting anchors highlighted in results table
REPORTING_PROFILES: List[str] = [
    "airtel_combo_60gb",   # 0.08 — cheapest accessible option
    "airtel_daily_1gb",    # 0.20 — typical budget daily user
    "mtn_daily_1500mb",    # 0.33 — most common MTN entry point
    "rura_mtn_inbundle",   # 0.85 — official regulatory benchmark
]

# RURA quarterly tariff history
RURA_QUARTERLY_TARIFFS: Dict[str, Any] = {
    "MTN_Rwandacell": {
        "Q2_2025": 0.9702,
        "Q3_2025": 0.9594,
        "Q4_2025": 0.8573,
        "Q1_2026": 0.8463,
        "Q2_2026": 0.9967,
    },
    "Airtel_Rwanda": {
        "Q2_2025": 0.2683,
        "Q3_2025": 0.2475,
        "Q4_2025": 0.2433,
        "Q1_2026": 0.2310,
        "Q2_2026": 0.2310,
    },
    "National_ISP_Average": {
        "Q2_2025": 0.8543,
        "Q3_2025": 0.8328,
        "Q4_2025": 0.7597,
        "Q1_2026": 0.7556,
        "Q2_2026": 0.7894,
    },
}

RURA_OUT_OF_BUNDLE: Dict[str, float] = {
    "MTN_Rwandacell": 10.00,
    "Airtel_Rwanda":   5.00,
}

# Q1 2026 is the primary reference quarter (most recent complete figure).
# Logged in every aggregated summary so the choice is always traceable.
RURA_REFERENCE_QUARTER: str = "Q1_2026"

# ---------------------------------------------------------------------------
# Blocklist loading
# ---------------------------------------------------------------------------
# Primary URL plus two fallback mirrors (tried in order on any failure/403).
EASYPRIVACY_URLS = [
    "https://easylist.to/easylist/easyprivacy.txt",
    "https://raw.githubusercontent.com/easylist/easylist/master/easyprivacy/easyprivacy.txt",
    "https://filters.adtidy.org/extension/ublock/filters/118_optimized.txt",
]
EASYPRIVACY_MAX_AGE_DAYS = 7


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _load_easyprivacy(cache_path: Path, no_fetch: bool = False) -> Tuple[Set[str], Dict[str, Any]]:
    """
    Load EasyPrivacy domain rules.

    When no_fetch=True (--blocklist-dir mode): load from cache_path as-is,
    never fetch from the network — guarantees list version parity across sessions.
    When no_fetch=False: normal behaviour — fetch if cache is older than 7 days.

    Returns (domains_set, metadata_dict).
    metadata_dict contains: path, sha256, rule_count, file_mtime_utc, fetched.
    """
    import hashlib

    domains: Set[str] = set()

    if no_fetch:
        if not cache_path.exists():
            log.error(f"--blocklist-dir: EasyPrivacy file not found at {cache_path} — cannot proceed")
            raise FileNotFoundError(str(cache_path))
        log.info(f"EasyPrivacy: pinned file {cache_path} (no-fetch mode)")
    else:
        need_fetch = True
        if cache_path.exists():
            age_days = (time.time() - cache_path.stat().st_mtime) / 86400
            if age_days < EASYPRIVACY_MAX_AGE_DAYS:
                need_fetch = False
                log.info(f"EasyPrivacy cache is {age_days:.1f} days old — using cached copy")

        if need_fetch:
            fetched = False
            for url in EASYPRIVACY_URLS:
                log.info(f"Fetching EasyPrivacy from {url} …")
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        text = resp.read().decode("utf-8", errors="replace")
                    cache_path.parent.mkdir(parents=True, exist_ok=True)
                    cache_path.write_text(text, encoding="utf-8")
                    log.info(f"EasyPrivacy downloaded from {url} and cached.")
                    fetched = True
                    break
                except Exception as exc:
                    log.warning(f"EasyPrivacy fetch failed ({url}): {exc} — trying next mirror")

            if not fetched:
                if cache_path.exists():
                    log.warning("All EasyPrivacy mirrors failed — falling back to stale cache.")
                else:
                    log.warning("All EasyPrivacy mirrors failed and no cache available — skipping.")
                    meta: Dict[str, Any] = {"path": str(cache_path), "sha256": None,
                                            "rule_count": 0, "file_mtime_utc": None,
                                            "fetched": False, "no_fetch": no_fetch}
                    return domains, meta

    raw = cache_path.read_text(encoding="utf-8", errors="replace")
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("||") and line.endswith("^"):
            domain = line[2:-1].split("/")[0].split("^")[0]
            if domain:
                domains.add(domain.lower())

    sha = _sha256_file(cache_path)
    mtime = datetime.fromtimestamp(cache_path.stat().st_mtime, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    # Extract version/date from first 10 lines of the list file
    version_line = ""
    for line in raw.splitlines()[:10]:
        if "Version:" in line or "Last modified:" in line:
            version_line += line.strip() + " | "
    meta = {
        "path": str(cache_path),
        "sha256": sha,
        "rule_count": len(domains),
        "file_mtime_utc": mtime,
        "list_header": version_line.strip(" | "),
        "no_fetch": no_fetch,
    }
    log.info(f"EasyPrivacy: loaded {len(domains):,} domain rules | SHA256={sha[:16]}…")
    return domains, meta


def _load_tracker_radar(radar_dir: Path) -> Tuple[Set[str], Dict[str, Any]]:
    """
    Load DuckDuckGo Tracker Radar domains from the domains/ folder.

    Each file is named <domain>.json (e.g. 'googletagmanager.com.json').
    The stem of the filename IS the tracker domain — no JSON parsing required.
    Returns (domains_set, metadata_dict).
    metadata_dict contains: path, file_count, domain_count, newest_file_mtime_utc.
    """
    from urllib.parse import unquote
    domains: Set[str] = set()
    count = 0
    newest_mtime = 0.0
    for json_file in radar_dir.rglob("*.json"):
        stem = unquote(json_file.stem).lower()
        if "." in stem and not stem.startswith("."):
            domains.add(stem)
        mt = json_file.stat().st_mtime
        if mt > newest_mtime:
            newest_mtime = mt
        count += 1

    newest_str = (
        datetime.fromtimestamp(newest_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if newest_mtime else "unknown"
    )
    meta = {
        "path": str(radar_dir),
        "file_count": count,
        "domain_count": len(domains),
        "newest_file_mtime_utc": newest_str,
    }
    log.info(f"Tracker Radar: loaded {len(domains):,} domains from {count:,} files")
    return domains, meta


def build_tracker_domains(
    easyprivacy_cache: Path,
    radar_dir: Path,
    no_fetch: bool = False,
) -> Tuple[Set[str], Dict[str, Any]]:
    """
    Merge EasyPrivacy and DuckDuckGo Tracker Radar into one set.
    Returns (merged_domains, list_metadata_dict) for embedding in run metadata JSON.
    """
    ep_domains, ep_meta = _load_easyprivacy(easyprivacy_cache, no_fetch=no_fetch)
    tr_domains, tr_meta = _load_tracker_radar(radar_dir)
    merged = ep_domains | tr_domains
    log.info(
        f"TRACKER_DOMAINS merged: {len(merged):,} total "
        f"(EasyPrivacy={len(ep_domains):,}, TrackerRadar={len(tr_domains):,})"
    )
    list_meta = {
        "easyprivacy": ep_meta,
        "tracker_radar": tr_meta,
        "merged_domain_count": len(merged),
    }
    return merged, list_meta


# Will be populated at startup in main()
TRACKER_DOMAINS: Set[str] = set()

# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

def extract_etld_plus_one(url: str) -> str:
    """Return the eTLD+1 of a URL (e.g. 'google.com' for 'fonts.google.com')."""
    try:
        ext = tldextract.extract(url)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        # Fallback for bare IPs or unusual URLs
        hostname = urlparse(url).hostname
        if not hostname:
            return ""
        parts = hostname.lower().split(".")
        if len(parts) >= 2:
            return f"{parts[-2]}.{parts[-1]}"
        return hostname.lower()
    except Exception:
        return ""


def is_third_party_tracker(request_url: str, page_domain: str) -> bool:
    """Return True if the request domain is a known tracker and is third-party."""
    req_domain = extract_etld_plus_one(request_url)
    if not req_domain or req_domain == page_domain:
        return False
    req_hostname = urlparse(request_url).hostname or ""
    req_hostname = req_hostname.lower()

    for tracker in TRACKER_DOMAINS:
        if req_domain == tracker or req_hostname == tracker or req_hostname.endswith(f".{tracker}"):
            return True
    return False


# ---------------------------------------------------------------------------
# Consent banner handler — rewritten for full CMP coverage
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Selector tables — accept and reject variants across all supported CMPs.
# Tracker classification logic (Disconnect / EasyPrivacy / Tracker Radar /
# eTLD+1) and the 5-second settling window are intentionally unchanged.
# ---------------------------------------------------------------------------

# Accept selectors: vendor IDs first (most specific), then text variants.
_ACCEPT_SELECTORS = [
    # OneTrust
    "#onetrust-accept-btn-handler",
    # Cookiebot
    "#CybotCookiebotDialogBodyButtonAccept",
    # CookieYes
    ".cky-btn-accept-all",
    # Complianz
    ".cmplz-accept",
    # Sourcepoint iframe inner
    "#sp-accept-btn",
    # Text variants — English
    "button:has-text('Accept All')",
    "button:has-text('Accept all')",
    "button:has-text('Accept')",
    "button:has-text('Allow All')",
    "button:has-text('Allow all')",
    "button:has-text('Allow')",
    "button:has-text('Agree')",
    "button:has-text('I agree')",
    "button:has-text('OK')",
    "button:has-text('Got it')",
    "button:has-text('Got It')",
    # Text variants — French
    "button:has-text('Tout accepter')",
    "button:has-text('Accepter')",
    "button:has-text('Accepter tout')",
    # Generic anchors / divs sometimes used instead of buttons
    "a:has-text('Accept All')",
    "a:has-text('Accept')",
    "[aria-label='Accept All']",
    "[aria-label='Accept all cookies']",
]

# Reject selectors: vendor IDs first, then text variants.
_REJECT_SELECTORS = [
    # OneTrust
    "#onetrust-reject-all-handler",
    # Cookiebot
    "#CybotCookiebotDialogBodyButtonDecline",
    "#CybotCookiebotDialogBodyButtonLevelOptinDeclineAll",
    # CookieYes
    ".cky-btn-reject",
    # Complianz
    ".cmplz-deny",
    # Sourcepoint iframe inner
    "#sp-reject-btn",
    # Text variants — English
    "button:has-text('Reject All')",
    "button:has-text('Reject all')",
    "button:has-text('Reject')",
    "button:has-text('Decline')",
    "button:has-text('Decline All')",
    "button:has-text('Refuse')",
    "button:has-text('Only Essential')",
    "button:has-text('Only necessary')",
    "button:has-text('Necessary only')",
    "button:has-text('Use necessary cookies only')",
    "button:has-text('Deny')",
    # Text variants — French
    "button:has-text('Refuser')",
    "button:has-text('Tout refuser')",
    "button:has-text('Refuser tout')",
    # Generic
    "a:has-text('Reject All')",
    "a:has-text('Decline')",
    "[aria-label='Reject All']",
    "[aria-label='Reject all cookies']",
]

# CMP container selectors — used for banner *presence* detection only (not clicking).
_BANNER_CONTAINER_SELECTORS = [
    "#onetrust-banner-sdk",
    "#onetrust-consent-sdk",
    "#CybotCookiebotDialog",
    "#CybotCookiebotDialogBody",
    ".cky-consent-container",
    ".cky-consent-bar",
    "#cmplz-cookiebanner-container",
    ".cmplz-cookiebanner",
    "#sp_message_container",          # Sourcepoint
    "[id^='sp_message_iframe']",      # Sourcepoint iframe wrapper
    "#cookie-notice",
    "#cookie-banner",
    "[id*='cookie'][id*='banner']",
    "[id*='consent'][id*='banner']",
    "[class*='cookie-banner']",
    "[class*='consent-banner']",
    "[class*='cookie-notice']",
    "[class*='gdpr']",
]

# Multi-word phrases that reliably signal a consent banner in page body text.
# Single words like "cookie" / "privacy" are intentionally excluded — they appear
# on countless pages that have no banner (footers, policy links, blog posts).
# Only use phrases that are practically exclusive to live banner copy.
_BANNER_TEXT_FRAGMENTS = [
    "we use cookies",
    "nous utilisons des cookies",
    "this website uses cookies",
    "we value your privacy",
    "accept all cookies",
    "reject all cookies",
    "manage cookie",
    "cookie preferences",
    "cookie settings",
    "your cookie choices",
    "tout accepter",
    "tout refuser",
    "gérer les cookies",
    "paramètres des cookies",
]


async def _element_is_visible_nowait(loc) -> bool:
    """
    Check visibility without any polling wait.
    timeout=0 tells Playwright: return immediately if not visible, don't poll.
    """
    try:
        return await loc.is_visible(timeout=0)
    except Exception:
        return False


async def _try_selectors_in_frames(
    page: "Page",
    selectors: List[str],
) -> Tuple[bool, str]:
    """
    Try each selector first on the main frame, then inside every child iframe.
    Uses timeout=0 on all checks — no polling wait, returns immediately.
    After a visible element is confirmed, clicks with a generous timeout.
    Returns (clicked: bool, matched_selector: str).
    """
    all_frames = [page] + list(page.frames)
    for frame in all_frames:
        for selector in selectors:
            try:
                loc = frame.locator(selector)
                # count() is synchronous-equivalent; is_visible(timeout=0) never waits
                if await loc.count() > 0 and await _element_is_visible_nowait(loc.first):
                    await loc.first.click(timeout=5000)
                    return True, selector
            except Exception:
                continue
    return False, ""


async def _detect_banner_presence(page: "Page") -> Tuple[bool, str]:
    """
    Detect whether a CMP banner is present without clicking anything.
    All checks use timeout=0 — no polling, no waiting.
    Returns (banner_present: bool, banner_type: str).
    """
    all_frames = [page] + list(page.frames)
    for frame in all_frames:
        for sel in _BANNER_CONTAINER_SELECTORS:
            try:
                loc = frame.locator(sel)
                if await loc.count() > 0 and await _element_is_visible_nowait(loc.first):
                    return True, sel
            except Exception:
                continue
        # Fallback: visible text containing banner-specific phrases (no timeout involved)
        try:
            body_text = (await frame.inner_text("body", timeout=0)).lower()
            for fragment in _BANNER_TEXT_FRAGMENTS:
                if fragment in body_text:
                    return True, "text_match"
        except Exception:
            continue
    return False, ""


async def handle_consent_banner(
    page: "Page",
    action: str,
) -> Tuple[bool, str, bool, str, bool]:
    """
    Detect consent banner presence and optionally click accept or reject.

    Returns a 5-tuple:
      banner_found     : bool  — a CMP banner was detected on the page
      banner_type      : str   — matched container selector or "text_match" or ""
      reject_available : bool  — a reject/decline button was found (regardless of action)
      clicked_selector : str   — the selector that was clicked (empty if nothing clicked)
      interacted       : bool  — a button was actually clicked

    action must be "accept", "reject", or "detect_only".

    Performance contract: the entire function is capped at 3 seconds via asyncio.wait_for.
    All DOM checks use timeout=0 (no polling wait). A click timeout of 5 s is only applied
    after a visible element has already been confirmed — it never fires on no-banner pages.
    Tracker classification logic and 5-second settling window are unchanged from session 1.
    """
    async def _inner() -> Tuple[bool, str, bool, str, bool]:
        banner_found = False
        banner_type = ""
        reject_available = False
        clicked_selector = ""
        interacted = False

        # 1. Detect banner presence (all no-wait)
        banner_found, banner_type = await _detect_banner_presence(page)

        # 2. Check reject availability regardless of action
        _rej_found, _rej_sel = await _try_selectors_in_frames(page, _REJECT_SELECTORS)
        reject_available = _rej_found

        if action == "detect_only":
            return banner_found, banner_type, reject_available, "", False

        # 3. Click the requested button (only if we have a banner or we're probing)
        selectors = _ACCEPT_SELECTORS if action == "accept" else _REJECT_SELECTORS
        clicked, selector = await _try_selectors_in_frames(page, selectors)
        if clicked:
            log.info(f"Triggered consent {action.upper()} via selector: {selector}")
            clicked_selector = selector
            interacted = True
            if not banner_found:
                banner_found = True
                banner_type = f"button_match:{selector}"

        return banner_found, banner_type, reject_available, clicked_selector, interacted

    try:
        # Hard 3-second cap on the entire banner search.
        # On pages with no banner (the common case for all 22 study sites) this
        # returns in <50ms because all DOM checks are timeout=0.
        return await asyncio.wait_for(_inner(), timeout=3.0)
    except asyncio.TimeoutError:
        log.debug("handle_consent_banner: 3s hard cap reached — no banner found")
        return False, "", False, "", False
    except Exception as e:
        log.debug(f"Consent handler ({action}) error: {e}")
        return False, "", False, "", False


# ---------------------------------------------------------------------------
# REQ 1 — Banner detector validation (standalone test mode)
# ---------------------------------------------------------------------------

# Local CMP fixture definitions — served by a temporary http.server instance.
# Each entry maps to a file in tests/cmp_fixtures/.
# Fields:
#   file         : filename under tests/cmp_fixtures/
#   name         : human-readable label
#   expect_banner: True → must detect a banner (positive control)
#                  False → must NOT detect a banner (negative control)
#   is_study_site: True → result is reported but does not count toward pass/fail
#                  (cnn.com is listed here for parity reporting, not as a fixture)
CMP_FIXTURES = [
    {"file": "onetrust.html",   "name": "1. OneTrust",          "expect_banner": True,  "is_study_site": False},
    {"file": "cookiebot.html",  "name": "2. Cookiebot",         "expect_banner": True,  "is_study_site": False},
    {"file": "cookieyes.html",  "name": "3. CookieYes",         "expect_banner": True,  "is_study_site": False},
    {"file": "complianz.html",  "name": "4. Complianz",         "expect_banner": True,  "is_study_site": False},
    {"file": "generic_en.html", "name": "5. Generic EN",        "expect_banner": True,  "is_study_site": False},
    {"file": "generic_fr.html", "name": "6. Generic FR",        "expect_banner": True,  "is_study_site": False},
    {"file": "iframe_cmp.html", "name": "7. Iframe CMP",        "expect_banner": True,  "is_study_site": False},
    {"file": "no_banner.html",  "name": "8. No banner (control)","expect_banner": False, "is_study_site": False},
]

MOBILE_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 11; Infinix X688B) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/114.0.0.0 Mobile Safari/537.36"
)

# Fixture server port — choose one unlikely to conflict
_FIXTURE_SERVER_PORT = 18542


async def run_banner_validation(
    output_root: Path,
    timeout_ms: int = 30000,
    override_url: str = "",
    fixture_dir: Optional[Path] = None,
) -> bool:
    """
    Banner detector validation using local CMP fixture pages.

    Spins up a temporary python http.server on localhost:{_FIXTURE_SERVER_PORT},
    serves tests/cmp_fixtures/, then navigates to each fixture page and runs
    handle_consent_banner() with both "accept" and "reject" actions.

    Pass conditions (all must be true):
      - Fixtures 1-7 (expect_banner=True): banner_found=True AND reject_available=True
      - Fixture 8 (expect_banner=False): banner_found=False

    If override_url is set, only that single URL is probed (no local server started).
    The URL tested is always printed explicitly in the output.

    For each probe prints: URL, banner_found, banner_type, accept selector matched,
    reject selector matched, and screenshot path.
    """
    import subprocess
    import socket
    import signal

    output_root.mkdir(parents=True, exist_ok=True)

    if fixture_dir is None:
        # Default: tests/cmp_fixtures/ relative to this script's location
        fixture_dir = Path(__file__).parent / "tests" / "cmp_fixtures"

    # -----------------------------------------------------------------------
    # Override-URL mode: single external URL, no local server
    # -----------------------------------------------------------------------
    if override_url:
        print("\n" + "=" * 60)
        print("BANNER DETECTOR VALIDATION — custom URL mode")
        print("=" * 60)
        print(f"\n→ Probing : custom")
        print(f"  URL     : {override_url}")
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                ctx: BrowserContext = await browser.new_context(
                    viewport={"width": 360, "height": 640},
                    user_agent=MOBILE_USER_AGENT,
                )
                pg = await ctx.new_page()
                await pg.goto(override_url, wait_until="domcontentloaded", timeout=timeout_ms)
                try:
                    await pg.wait_for_load_state("networkidle", timeout=8000)
                except Exception:
                    pass
                await asyncio.sleep(2)
                bf, bt, ra, cs_acc, _ = await handle_consent_banner(pg, action="accept")
                _, _, _, cs_rej, _ = await handle_consent_banner(pg, action="reject")
                ss = output_root / "banner_validation_custom.png"
                await pg.screenshot(path=str(ss), full_page=False)
                await ctx.close()
                await browser.close()
        except Exception as exc:
            print(f"  ERROR: {exc}")
            bf, bt, ra, cs_acc, cs_rej = False, "", False, "", ""
            ss = output_root / "banner_validation_custom.png"
        status = "✓ FOUND" if bf else "✗ NOT FOUND"
        print(f"  banner_found      : {bf}   [{status}]")
        print(f"  banner_type       : {bt or '(none)'}")
        print(f"  accept_selector   : {cs_acc or '(none)'}")
        print(f"  reject_available  : {ra}")
        print(f"  reject_selector   : {cs_rej or '(none)'}")
        print(f"  screenshot        : {ss}")
        print(f"  url_tested        : {override_url}")
        print("=" * 60)
        if not bf:
            print("HALT: banner_found=False on custom URL. Do NOT proceed to the full run.")
            return False
        print("Banner validation PASSED.")
        return True

    # -----------------------------------------------------------------------
    # Fixture mode: start local HTTP server, test all 8 fixtures
    # -----------------------------------------------------------------------
    if not fixture_dir.exists():
        print(f"ERROR: fixture directory not found: {fixture_dir}")
        print("Run from the project root or pass --fixture-dir.")
        return False

    # Start http.server in background serving the fixture directory
    server_proc = subprocess.Popen(
        ["python", "-m", "http.server", str(_FIXTURE_SERVER_PORT), "--directory", str(fixture_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # Wait for server to be ready (up to 3 s)
    base_url = f"http://localhost:{_FIXTURE_SERVER_PORT}"
    for _ in range(30):
        try:
            with socket.create_connection(("localhost", _FIXTURE_SERVER_PORT), timeout=0.1):
                break
        except OSError:
            await asyncio.sleep(0.1)

    print("\n" + "=" * 60)
    print("BANNER DETECTOR VALIDATION — local fixture mode")
    print(f"Serving fixtures from: {fixture_dir}")
    print(f"Server: {base_url}")
    print("=" * 60)

    results: List[Dict[str, Any]] = []

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)

            for fixture in CMP_FIXTURES:
                url = f"{base_url}/{fixture['file']}"
                name = fixture["name"]
                slug = fixture["file"].replace(".", "_")
                ss_path = output_root / f"fixture_{slug}.png"

                print(f"\n→ {name}")
                print(f"  URL          : {url}")

                try:
                    ctx = await browser.new_context(
                        viewport={"width": 360, "height": 640},
                        user_agent=MOBILE_USER_AGENT,
                    )
                    pg = await ctx.new_page()
                    await pg.goto(url, wait_until="domcontentloaded", timeout=10000)
                    # Local pages load instantly; small sleep lets inline JS run
                    await asyncio.sleep(0.5)

                    # --- accept probe ---
                    bf, bt, ra, cs_acc, _ = await handle_consent_banner(pg, action="accept")

                    # --- reject probe (fresh page load so accept didn't dismiss banner) ---
                    # Reload the page to get a fresh banner for the reject test
                    await pg.goto(url, wait_until="domcontentloaded", timeout=10000)
                    await asyncio.sleep(0.5)
                    _, _, _, cs_rej, _ = await handle_consent_banner(pg, action="reject")

                    await pg.screenshot(path=str(ss_path), full_page=False)
                    await ctx.close()

                    expect = fixture["expect_banner"]
                    acc_ok = "✓" if (bf == expect) else "✗"
                    rej_ok = "✓" if (ra == expect) else "✗"

                    print(f"  banner_found      : {bf}   {acc_ok} (expected {expect})")
                    print(f"  banner_type       : {bt or '(none)'}")
                    print(f"  accept_selector   : {cs_acc or '(none)'}")
                    print(f"  reject_available  : {ra}   {rej_ok}")
                    print(f"  reject_selector   : {cs_rej or '(none)'}")
                    print(f"  screenshot        : {ss_path}")
                    print(f"  url_tested        : {url}")

                    results.append({
                        "name": name, "url": url,
                        "banner_found": bf, "banner_type": bt,
                        "accept_selector": cs_acc, "reject_available": ra,
                        "reject_selector": cs_rej,
                        "expect_banner": expect,
                        "pass": (bf == expect) and (ra == expect),
                    })

                except Exception as exc:
                    print(f"  ERROR: {exc}")
                    results.append({
                        "name": name, "url": url,
                        "banner_found": False, "banner_type": "",
                        "accept_selector": "", "reject_available": False,
                        "reject_selector": "",
                        "expect_banner": fixture["expect_banner"],
                        "pass": False,
                    })

            await browser.close()

    finally:
        server_proc.terminate()

    # -----------------------------------------------------------------------
    # Pass/fail verdict
    # -----------------------------------------------------------------------
    passed = [r for r in results if r["pass"]]
    failed = [r for r in results if not r["pass"]]

    print("\n" + "=" * 60)
    print(f"RESULTS: {len(passed)}/{len(results)} fixtures passed")
    if failed:
        print("FAILED fixtures:")
        for r in failed:
            print(f"  ✗ {r['name']}  (banner_found={r['banner_found']}, "
                  f"reject_available={r['reject_available']}, expected={r['expect_banner']})")
    print("=" * 60)

    all_pass = all(r["pass"] for r in results)
    if not all_pass:
        print(
            "HALT: Banner detector failed one or more fixture checks.\n"
            "Do NOT proceed to the full run until all 8 fixtures pass."
        )
        return False

    print("Banner validation PASSED — all 8 fixtures behaved as expected.")
    return True


# ---------------------------------------------------------------------------
# REQ 2 — Vantage point metadata
# ---------------------------------------------------------------------------

def collect_vantage_point() -> Dict[str, Any]:
    """
    Query ipinfo.io once at session start to record public IP, country,
    ISP/organisation name, and UTC timestamp into the run metadata JSON.
    Returns a dict; on failure returns a dict with error key so the run proceeds.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/json",
            headers={"Accept": "application/json", "User-Agent": "tracker-measurement/2"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        return {
            "timestamp_utc": ts,
            "public_ip": data.get("ip", "unknown"),
            "country": data.get("country", "unknown"),
            "region": data.get("region", "unknown"),
            "city": data.get("city", "unknown"),
            "org": data.get("org", "unknown"),   # e.g. "AS36864 MTN Rwanda"
        }
    except Exception as exc:
        log.warning(f"Could not collect vantage-point info: {exc}")
        return {"timestamp_utc": ts, "error": str(exc)}


# ---------------------------------------------------------------------------
# HAR byte extraction — (unchanged)
# ---------------------------------------------------------------------------

def _enrich_from_har(network_requests: List[Dict[str, Any]], har_path: Path) -> None:
    """
    Re-parse the saved HAR file and apply _transferSize as the primary byte measure.

    Rules per spec:
      _transferSize > 0  → bytes_transferred = _transferSize  (includes headers + framing)
      _transferSize == -1 → bytes_transferred = 0, cached = True
      _transferSize missing → bytes_transferred = bytes_header (fallback), bytes_source = "header_fallback"

    Note: _transferSize (wire bytes including HTTP headers/framing) differs from
    response.bodySize (decoded body only) — both fields are labelled accordingly.
    """
    if not har_path.exists():
        log.warning(f"HAR file not found for enrichment: {har_path}")
        return

    try:
        har_data = json.loads(har_path.read_bytes())
    except Exception as exc:
        log.warning(f"Could not parse HAR file {har_path}: {exc}")
        return

    entries = har_data.get("log", {}).get("entries", [])

    # Build a URL → list[entry] map (a URL can appear multiple times)
    from collections import defaultdict
    har_by_url: Dict[str, List[Dict]] = defaultdict(list)
    for entry in entries:
        url = entry.get("request", {}).get("url", "")
        har_by_url[url].append(entry)

    # Track how many of each URL we've consumed to handle duplicates
    consumed: Dict[str, int] = defaultdict(int)

    for rec in network_requests:
        url = rec.get("url", "")
        idx = consumed[url]
        matching = har_by_url.get(url, [])

        if idx < len(matching):
            entry = matching[idx]
            consumed[url] += 1
        else:
            # URL not in HAR — keep header fallback
            rec.setdefault("bytes_source", "header_fallback")
            continue

        # Keep the original header value for comparison
        rec["bytes_header"] = rec.get("bytes", 0)

        # Playwright writes _transferSize under entry.response._transferSize;
        # the HAR spec places it at the entry level — check both.
        response_obj = entry.get("response", {})
        transfer_size = entry.get("_transferSize", response_obj.get("_transferSize"))

        # If _transferSize is absent, fall back to HAR bodySize, then content.size
        if transfer_size is None:
            body_size = response_obj.get("bodySize")
            content_size = response_obj.get("content", {}).get("size")
            if body_size is not None and body_size >= 0:
                transfer_size = body_size
            elif content_size is not None and content_size >= 0:
                transfer_size = content_size

        if transfer_size is None:
            rec["bytes_transferred"] = rec["bytes_header"]
            rec["bytes_source"] = "header_fallback"
        elif transfer_size == -1:
            rec["bytes_transferred"] = 0
            rec["cached"] = True
            rec["bytes_source"] = "har_cached"
        else:
            rec["bytes_transferred"] = max(0, transfer_size)
            rec["bytes_source"] = "har_transfer_size"

        # Update the primary "bytes" field to the HAR-derived value
        rec["bytes"] = rec["bytes_transferred"]


# ---------------------------------------------------------------------------
# REQ 7 — Per-run request accounting helper
# ---------------------------------------------------------------------------

def _count_byte_sources(network_requests: List[Dict[str, Any]]) -> Dict[str, int]:
    """
    Count how many requests in this run got bytes from each source.

    Keys returned:
      total_requests        — all intercepted responses
      har_transfer_size     — _transferSize present and > -1 (wire bytes incl. headers/framing)
      har_cached            — _transferSize == -1 (served from HTTP cache, 0 wire bytes)
      header_fallback       — _transferSize absent; fell back to content-length response header
    """
    counts: Dict[str, int] = {
        "total_requests": len(network_requests),
        "har_transfer_size": 0,
        "har_cached": 0,
        "header_fallback": 0,
    }
    for r in network_requests:
        src = r.get("bytes_source", "header_fallback")
        if src == "har_transfer_size":
            counts["har_transfer_size"] += 1
        elif src == "har_cached":
            counts["har_cached"] += 1
        else:
            counts["header_fallback"] += 1
    return counts


# ---------------------------------------------------------------------------
# REQ 6 — Connectivity guard
# ---------------------------------------------------------------------------

CONNECTIVITY_PROBE_HOST = "dns.google"       # stable, well-known resolver
CONNECTIVITY_PROBE_URL  = "https://dns.google/resolve?name=google.com&type=A"
CONNECTIVITY_MAX_RETRIES = 3
CONNECTIVITY_BACKOFF_BASE_S = 10  # seconds; doubles each retry

# Playwright error substrings that signal a network-level (not site-specific) failure
_NETWORK_ERROR_SUBSTRINGS = (
    "ERR_INTERNET_DISCONNECTED",
    "ERR_NAME_NOT_RESOLVED",
    "ERR_NETWORK_CHANGED",
    "net::ERR_",
)


async def check_connectivity() -> bool:
    """
    Probe connectivity with a DNS lookup + HEAD to a stable host.
    Returns True if reachable, False otherwise.
    """
    import socket
    loop = asyncio.get_event_loop()
    try:
        # 1. DNS resolve
        await loop.run_in_executor(None, lambda: socket.getaddrinfo(CONNECTIVITY_PROBE_HOST, 443))
        # 2. HTTP HEAD
        req = urllib.request.Request(CONNECTIVITY_PROBE_URL, method="HEAD",
                                     headers={"User-Agent": "tracker-measurement/2"})
        await loop.run_in_executor(
            None, lambda: urllib.request.urlopen(req, timeout=8)
        )
        return True
    except Exception:
        return False


def _is_network_error(error_msg: str) -> bool:
    """Return True if the error string indicates a transient network failure."""
    return any(substr in error_msg for substr in _NETWORK_ERROR_SUBSTRINGS)


# ---------------------------------------------------------------------------
# Single-run measurement
# ---------------------------------------------------------------------------

async def run_single(
    site: Dict[str, Any],
    condition: str,
    run_number: int,
    output_dirs: Dict[str, Path],
    timeout_ms: int = 30000,
) -> Dict[str, Any]:
    """
    Execute one browser session for a given site / condition / repetition.
    Returns a summary dict; always returns (never raises) — failures are recorded.

    REQ 3 — The exact URL navigated to (from sites.json) is stored as
    ``target_url``, and the final URL after navigation is stored as
    ``actual_url`` (captures any redirects).

    REQ 4 — Cache handling on reload:
      After a consent click (Rejected / Accepted conditions), the post-click
      reload is performed in a *fresh browser context* that carries over only
      the consent cookies from the first context.  This guarantees the reload
      cannot be served from the HTTP cache while still honouring the CMP state.
      Approach chosen over CDP Network.setCacheDisabled because Playwright's
      context-level ``record_har_path`` must be set at context creation time;
      a fresh context lets us record a clean HAR for the reload phase without
      patching the existing context mid-flight.
    """
    url = site["url"]
    site_id = site["id"]
    domain = site["domain"]
    page_domain = extract_etld_plus_one(url)
    sanitized = domain.replace(".", "_")

    har_path = output_dirs["hars"] / f"{sanitized}_{condition}_run{run_number}.har"
    summary_path = output_dirs["logs"] / f"{sanitized}_{condition}_run{run_number}_summary.json"

    screenshot_path = (
        output_dirs["screenshots"] / f"{sanitized}_{condition}_run{run_number}.png"
    )

    network_requests: List[Dict[str, Any]] = []
    pre_reload = True
    banner_found = False
    banner_type = ""
    banner_interacted = False
    banner_selector = ""
    reject_available = False
    nav_status = "UNKNOWN"
    actual_url = url   # will be updated after navigation
    t_start = time.monotonic()
    error_msg: Optional[str] = None

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)

            # ----------------------------------------------------------------
            # Phase 1: Initial load context
            # ----------------------------------------------------------------
            context: BrowserContext = await browser.new_context(
                viewport={"width": 360, "height": 640},
                user_agent=MOBILE_USER_AGENT,
                record_har_path=str(har_path),
            )
            page = await context.new_page()

            async def on_response(res: Response) -> None:
                try:
                    req = res.request
                    content_length = 0
                    cl_header = res.headers.get("content-length", "")
                    if cl_header.strip().isdigit():
                        content_length = int(cl_header.strip())
                    network_requests.append({
                        "url": req.url,
                        "domain": extract_etld_plus_one(req.url),
                        "resource_type": req.resource_type,
                        "status": res.status,
                        "bytes": content_length,
                        "bytes_header": content_length,
                        "bytes_source": "header",
                        "is_third_party_tracker": is_third_party_tracker(req.url, page_domain),
                        "pre_reload": pre_reload,
                        "cached": False,
                    })
                except Exception as exc:
                    log.debug(f"Error logging response: {exc}")

            page.on("response", on_response)

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                # REQ 3: capture the actual URL after any redirects
                actual_url = page.url
                nav_status = "SUCCESS_DOMCONTENTLOADED"

                if condition in ("Rejected", "Accepted"):
                    action = "reject" if condition == "Rejected" else "accept"
                    bf, bt, ra, cs, interacted = await handle_consent_banner(page, action=action)
                    banner_found = bf
                    banner_type = bt
                    reject_available = ra
                    banner_interacted = interacted
                    banner_selector = cs

                    if banner_interacted:
                        await asyncio.sleep(3)
                        pre_reload = False

                        # ------------------------------------------------
                        # REQ 4: post-click reload in a *fresh context* so
                        # the HTTP cache cannot serve stale responses.
                        # Only consent cookies are carried over.
                        # ------------------------------------------------
                        consent_cookies = await context.cookies()
                        await context.close()

                        har_reload_path = (
                            output_dirs["hars"]
                            / f"{sanitized}_{condition}_run{run_number}_reload.har"
                        )
                        reload_context: BrowserContext = await browser.new_context(
                            viewport={"width": 360, "height": 640},
                            user_agent=MOBILE_USER_AGENT,
                            record_har_path=str(har_reload_path),
                        )
                        await reload_context.add_cookies(consent_cookies)
                        reload_page = await reload_context.new_page()
                        reload_page.on("response", on_response)

                        await reload_page.goto(
                            actual_url, wait_until="domcontentloaded", timeout=timeout_ms
                        )
                        try:
                            await reload_page.wait_for_load_state("networkidle", timeout=10000)
                            nav_status = "SUCCESS_NETWORKIDLE"
                        except Exception:
                            pass

                        # 5-second settling window — intentionally unchanged
                        await asyncio.sleep(5)

                        # B4: screenshot after settling window
                        try:
                            await reload_page.screenshot(path=str(screenshot_path), full_page=False)
                        except Exception:
                            pass

                        await reload_context.close()
                        # Merge reload HAR into the main HAR path reference
                        har_path = har_reload_path

                    else:
                        # No banner found — settle and close normally
                        try:
                            await page.wait_for_load_state("networkidle", timeout=10000)
                            nav_status = "SUCCESS_NETWORKIDLE"
                        except Exception:
                            pass
                        await asyncio.sleep(5)
                        # B4: screenshot after settling window
                        try:
                            await page.screenshot(path=str(screenshot_path), full_page=False)
                        except Exception:
                            pass
                        await context.close()

                else:
                    # Initial_Load condition
                    try:
                        await page.wait_for_load_state("networkidle", timeout=10000)
                        nav_status = "SUCCESS_NETWORKIDLE"
                    except Exception:
                        pass

                    # 5-second settling window for delayed tracker injections
                    await asyncio.sleep(5)

                    # B4: screenshot after settling window
                    try:
                        await page.screenshot(path=str(screenshot_path), full_page=False)
                    except Exception:
                        pass
                    await context.close()

            except Exception as err:
                error_msg = str(err)
                nav_status = "FAILED"
                log.error(f"Navigation error on {url} [{condition} run={run_number}]: {err}")
                try:
                    await context.close()
                except Exception:
                    pass

            await browser.close()

    except Exception as outer_err:
        error_msg = str(outer_err)
        nav_status = "FAILED"
        log.error(f"Browser launch error on {url} [{condition} run={run_number}]: {outer_err}")

    duration = time.monotonic() - t_start

    # Task 2: Re-enrich bytes from HAR _transferSize
    _enrich_from_har(network_requests, har_path)

    # REQ 7: per-run request accounting
    byte_source_counts = _count_byte_sources(network_requests)

    # Compute metrics using HAR-derived bytes
    total_bytes = sum(r["bytes"] for r in network_requests)
    tracker_requests = [r for r in network_requests if r["is_third_party_tracker"]]
    tracker_bytes = sum(r["bytes"] for r in tracker_requests)
    tracker_share_pct = (tracker_bytes / total_bytes * 100) if total_bytes > 0 else 0.0

    # Post-reload figures (only meaningful for Conditions 2 & 3)
    post_requests = [r for r in network_requests if not r["pre_reload"]]
    post_tracker_bytes = sum(r["bytes"] for r in post_requests if r["is_third_party_tracker"])
    post_total_bytes = sum(r["bytes"] for r in post_requests)
    post_tracker_share_pct = (
        (post_tracker_bytes / post_total_bytes * 100) if post_total_bytes > 0 else 0.0
    )

    summary: Dict[str, Any] = {
        "site_id": site_id,
        "domain": domain,
        "category": site.get("category", ""),
        # REQ 3: both the configured URL and the actual navigated URL
        "target_url": url,
        "actual_url": actual_url,
        "page_domain": page_domain,
        "condition": condition,
        "run_number": run_number,
        "status": nav_status,
        "duration_s": round(duration, 2),
        "banner_found": banner_found,
        "banner_type": banner_type,
        "reject_available": reject_available,
        "banner_interacted": banner_interacted,
        "banner_selector": banner_selector,
        "screenshot_file": str(screenshot_path),
        "total_requests": len(network_requests),
        "total_bytes": total_bytes,
        "tracker_requests": len(tracker_requests),
        "tracker_bytes": tracker_bytes,
        "tracker_share_pct": round(tracker_share_pct, 2),
        "post_reload_total_bytes": post_total_bytes,
        "post_reload_tracker_bytes": post_tracker_bytes,
        "post_reload_tracker_share_pct": round(post_tracker_share_pct, 2),
        # REQ 7: per-run byte-source accounting
        # har_transfer_size counts requests whose wire-byte size (headers+framing) came from HAR
        # header_fallback counts requests that fell back to the content-length response header
        # har_cached counts requests served from HTTP cache (_transferSize == -1, 0 wire bytes)
        "request_accounting": byte_source_counts,
        "har_file": str(har_path),
        "requests_log": network_requests,
    }
    if error_msg:
        summary["error"] = error_msg

    # R1: atomic write — write to .tmp then rename so a crash never leaves a
    # half-written file that the resume checker treats as complete.
    tmp_path = summary_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    tmp_path.replace(summary_path)

    return summary


# ---------------------------------------------------------------------------
# REQ 6 — run_single wrapper with connectivity guard + retry
# ---------------------------------------------------------------------------

# Minimum HAR file size (bytes) for a run to be considered complete.
# Stub HARs from failed navigations are ~1.4 KB (1 entry).
_HAR_MIN_BYTES = 10_000


def _run_is_complete(summary_path: Path, har_path: Path) -> bool:
    """
    Return True if a previous run for this slot is complete and can be skipped.

    Complete = summary JSON exists + parses + run_status == "success" +
               HAR file is larger than _HAR_MIN_BYTES.
    Any missing or corrupt file → False (re-run).
    """
    if not summary_path.exists():
        return False
    # Reject any .tmp left by a crash
    if summary_path.suffix == ".tmp":
        return False
    try:
        data = json.loads(summary_path.read_bytes())
    except Exception:
        return False
    if data.get("run_status") != "success":
        return False
    if not har_path.exists():
        return False
    if har_path.stat().st_size < _HAR_MIN_BYTES:
        return False
    return True


async def run_single_with_retry(
    site: Dict[str, Any],
    condition: str,
    run_number: int,
    output_dirs: Dict[str, Path],
    run_log_path: Path,
    timeout_ms: int = 30000,
    fresh: bool = False,
) -> Dict[str, Any]:
    """
    Wraps run_single with:
      1. R1 Resume check: if a complete summary + HAR already exist for this slot,
         skip the browser run and return the cached result. Pass fresh=True to bypass.
      2. Pre-run connectivity check (DNS + HTTP HEAD to dns.google).
         If offline, waits with exponential backoff up to CONNECTIVITY_MAX_RETRIES times.
      3. Post-run retry on transient network errors (ERR_INTERNET_DISCONNECTED,
         ERR_NAME_NOT_RESOLVED) — also up to CONNECTIVITY_MAX_RETRIES attempts.

    Writes a per-run status entry to the run log file on every attempt.
    """
    domain = site["domain"]
    sanitized = domain.replace(".", "_")
    summary_path = output_dirs["logs"] / f"{sanitized}_{condition}_run{run_number}_summary.json"
    har_path = output_dirs["hars"] / f"{sanitized}_{condition}_run{run_number}.har"

    # R1: Resume check
    if not fresh and _run_is_complete(summary_path, har_path):
        log.info(f"  SKIP (already done): {domain} | {condition} | run {run_number}")
        cached = json.loads(summary_path.read_bytes())
        cached.setdefault("run_status", "success")
        cached.setdefault("retry_attempts", 0)
        cached["skipped"] = True
        return cached

    # --- Pre-run connectivity check ---
    for attempt in range(CONNECTIVITY_MAX_RETRIES + 1):
        online = await check_connectivity()
        if online:
            break
        if attempt < CONNECTIVITY_MAX_RETRIES:
            wait_s = CONNECTIVITY_BACKOFF_BASE_S * (2 ** attempt)
            log.warning(
                f"[connectivity] Offline before {domain}/{condition}/run{run_number} "
                f"— waiting {wait_s}s (attempt {attempt + 1}/{CONNECTIVITY_MAX_RETRIES})"
            )
            await asyncio.sleep(wait_s)
        else:
            log.error(
                f"[connectivity] Still offline after {CONNECTIVITY_MAX_RETRIES} retries "
                f"— marking {domain}/{condition}/run{run_number} as FAILED"
            )
            result = {
                "site_id": site["id"],
                "domain": domain,
                "condition": condition,
                "run_number": run_number,
                "status": "FAILED",
                "error": "ERR_INTERNET_DISCONNECTED (pre-run connectivity check)",
                "total_bytes": 0,
                "tracker_bytes": 0,
                "tracker_share_pct": 0.0,
                "post_reload_total_bytes": 0,
                "post_reload_tracker_bytes": 0,
                "post_reload_tracker_share_pct": 0.0,
                "banner_found": False,
                "banner_interacted": False,
                "banner_selector": "",
                "duration_s": 0.0,
                "request_accounting": _count_byte_sources([]),
                "run_status": "failed",
            }
            _write_run_log(run_log_path, site, condition, run_number, result, run_status="failed")
            return result

    # --- Run with network-error retry ---
    for attempt in range(1, CONNECTIVITY_MAX_RETRIES + 2):
        result = await run_single(site, condition, run_number, output_dirs, timeout_ms)
        error = result.get("error", "")
        is_net_err = _is_network_error(error) if error else False

        if result["status"].startswith("SUCCESS") or not is_net_err or attempt > CONNECTIVITY_MAX_RETRIES:
            run_status = "success" if result["status"].startswith("SUCCESS") else \
                         ("retried" if attempt > 1 else "failed")
            result["run_status"] = run_status
            result["retry_attempts"] = attempt - 1
            _write_run_log(run_log_path, site, condition, run_number, result, run_status=run_status)
            return result

        wait_s = CONNECTIVITY_BACKOFF_BASE_S * (2 ** (attempt - 1))
        log.warning(
            f"[retry] Network error on {domain}/{condition}/run{run_number}: {error!r} "
            f"— retrying in {wait_s}s (attempt {attempt}/{CONNECTIVITY_MAX_RETRIES})"
        )
        await asyncio.sleep(wait_s)

    # Should not reach here, but satisfy type checker
    result["run_status"] = "failed"
    return result


# ---------------------------------------------------------------------------
# Aggregation helpers — (unchanged logic)
# ---------------------------------------------------------------------------

def _safe_stdev(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    return statistics.stdev(values)


def _compute_cost_estimates(tracker_bytes: float) -> Dict[str, Any]:
    """Compute RWF cost of tracker traffic across all price profiles."""
    tracker_mb = tracker_bytes / (1024 * 1024)
    estimates: Dict[str, Any] = {}
    for profile, rwf_per_mb in PRICE_PROFILES.items():
        estimates[profile] = {
            "rwf_per_mb": rwf_per_mb,
            "estimated_cost_rwf": round(tracker_mb * rwf_per_mb, 6),
            "reporting_anchor": profile in REPORTING_PROFILES,
        }
    return estimates


def aggregate_condition_runs(
    runs: List[Dict[str, Any]],
    site: Dict[str, Any],
    condition: str,
) -> Dict[str, Any]:
    """Aggregate N repetitions of a single condition into mean/stdev metrics."""
    successful = [r for r in runs if r.get("status", "").startswith("SUCCESS")]
    failed_count = len(runs) - len(successful)

    total_bytes_vals = [r["total_bytes"] for r in successful]
    tracker_bytes_vals = [r["tracker_bytes"] for r in successful]
    tracker_share_vals = [r["tracker_share_pct"] for r in successful]
    post_tracker_share_vals = [r["post_reload_tracker_share_pct"] for r in successful]

    mean_total_bytes = statistics.mean(total_bytes_vals) if total_bytes_vals else 0.0
    mean_tracker_bytes = statistics.mean(tracker_bytes_vals) if tracker_bytes_vals else 0.0
    mean_tracker_share = statistics.mean(tracker_share_vals) if tracker_share_vals else 0.0
    stdev_tracker_share = _safe_stdev(tracker_share_vals)
    mean_post_tracker_share = statistics.mean(post_tracker_share_vals) if post_tracker_share_vals else 0.0

    banner_found = any(r.get("banner_found", False) for r in runs)
    banner_interacted = any(r.get("banner_interacted", False) for r in runs)

    # REQ 3: collect all actual_urls seen across runs
    actual_urls_seen = list({r.get("actual_url", site["url"]) for r in runs})

    agg: Dict[str, Any] = {
        "site_id": site["id"],
        "domain": site["domain"],
        "category": site.get("category", ""),
        "target_url": site["url"],
        "actual_urls_seen": actual_urls_seen,
        "condition": condition,
        "runs_completed": len(successful),
        "runs_failed": failed_count,
        "total_bytes_mean": round(mean_total_bytes, 2),
        "tracker_bytes_mean": round(mean_tracker_bytes, 2),
        "tracker_share_pct_mean": round(mean_tracker_share, 4),
        "tracker_share_pct_stdev": round(stdev_tracker_share, 4),
        "post_reload_tracker_share_pct_mean": round(mean_post_tracker_share, 4),
        "banner_found": banner_found,
        "banner_interacted": banner_interacted,
        "cost_estimates": _compute_cost_estimates(mean_tracker_bytes),
        "rura_reference_quarter": RURA_REFERENCE_QUARTER,
        "rura_quarterly_tariffs": RURA_QUARTERLY_TARIFFS,
        "run_summaries": [
            {
                "run_number": r["run_number"],
                "status": r.get("status"),
                "run_status": r.get("run_status", "unknown"),
                "retry_attempts": r.get("retry_attempts", 0),
                "total_bytes": r.get("total_bytes", 0),
                "tracker_bytes": r.get("tracker_bytes", 0),
                "tracker_share_pct": r.get("tracker_share_pct", 0.0),
                "duration_s": r.get("duration_s", 0.0),
                # REQ 7: per-run accounting inline in aggregated output
                "request_accounting": r.get("request_accounting", {}),
            }
            for r in runs
        ],
    }
    return agg


def aggregate_site_conditions(
    condition_aggs: Dict[str, Dict[str, Any]],
    site: Dict[str, Any],
) -> Dict[str, Any]:
    """Produce a final per-site aggregated JSON across all three conditions."""
    all_tracker_bytes = [
        v["tracker_bytes_mean"]
        for v in condition_aggs.values()
        if v["runs_completed"] > 0
    ]
    all_total_bytes = [
        v["total_bytes_mean"]
        for v in condition_aggs.values()
        if v["runs_completed"] > 0
    ]

    overall_tracker_bytes = statistics.mean(all_tracker_bytes) if all_tracker_bytes else 0.0
    overall_total_bytes = statistics.mean(all_total_bytes) if all_total_bytes else 0.0
    overall_tracker_share = (
        (overall_tracker_bytes / overall_total_bytes * 100) if overall_total_bytes > 0 else 0.0
    )

    return {
        "site_id": site["id"],
        "domain": site["domain"],
        "category": site.get("category", ""),
        "target_url": site["url"],
        "overall_tracker_bytes_mean": round(overall_tracker_bytes, 2),
        "overall_total_bytes_mean": round(overall_total_bytes, 2),
        "overall_tracker_share_pct": round(overall_tracker_share, 4),
        "cost_estimates": _compute_cost_estimates(overall_tracker_bytes),
        "conditions": condition_aggs,
        "rura_reference_quarter": RURA_REFERENCE_QUARTER,
        "rura_quarterly_tariffs": RURA_QUARTERLY_TARIFFS,
    }


# ---------------------------------------------------------------------------
# REQ 6 — Run log writer (extended with run_status field)
# ---------------------------------------------------------------------------

def _write_run_log(
    run_log_path: Path,
    site: Dict[str, Any],
    condition: str,
    run_number: int,
    result: Dict[str, Any],
    run_status: str = "",
) -> None:
    """
    Append one line per run to the structured run log.

    run_status values: success | retried | failed
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    domain = site["domain"]
    status = result.get("status", "FAILED")
    duration = result.get("duration_s", 0.0)
    banner_found = str(result.get("banner_found", False)).lower()
    tracker_share = result.get("tracker_share_pct", 0.0)
    error = result.get("error", "")
    retries = result.get("retry_attempts", 0)
    rs = run_status or ("success" if status.startswith("SUCCESS") else "failed")

    if status.startswith("SUCCESS"):
        interacted = str(result.get("banner_interacted", False)).lower()
        line = (
            f"[{ts}] site={domain} condition={condition} run={run_number} "
            f"status={status} run_status={rs} retries={retries} duration={duration}s "
            f"banner_found={banner_found} interacted={interacted} "
            f"tracker_share={tracker_share}%\n"
        )
    else:
        line = (
            f"[{ts}] site={domain} condition={condition} run={run_number} "
            f"status=FAILED run_status={rs} retries={retries} error={error!r}\n"
        )

    with open(run_log_path, "a", encoding="utf-8") as f:
        f.write(line)


# ---------------------------------------------------------------------------
# CSV export — (unchanged schema, new fields appended)
# ---------------------------------------------------------------------------

CSV_COLUMNS = [
    "site_id", "domain", "category", "condition",
    "total_bytes_mb", "tracker_bytes_mb", "tracker_share_pct",
    "tracker_share_pct_stdev", "runs_completed", "runs_failed",
    "cost_airtel_combo_60gb", "cost_airtel_daily_1gb",
    "cost_mtn_daily_1500mb", "cost_rura_mtn_inbundle",
    "cost_mtn_out_of_bundle", "cost_airtel_out_of_bundle",
    "banner_found", "banner_interacted",
]


def write_summary_csv(csv_path: Path, all_condition_aggs: List[Dict[str, Any]]) -> None:
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for agg in all_condition_aggs:
            costs = agg.get("cost_estimates", {})
            row = {
                "site_id": agg["site_id"],
                "domain": agg["domain"],
                "category": agg["category"],
                "condition": agg["condition"],
                "total_bytes_mb": round(agg["total_bytes_mean"] / (1024 * 1024), 6),
                "tracker_bytes_mb": round(agg["tracker_bytes_mean"] / (1024 * 1024), 6),
                "tracker_share_pct": agg["tracker_share_pct_mean"],
                "tracker_share_pct_stdev": agg["tracker_share_pct_stdev"],
                "runs_completed": agg["runs_completed"],
                "runs_failed": agg["runs_failed"],
                "cost_airtel_combo_60gb": costs.get("airtel_combo_60gb", {}).get("estimated_cost_rwf", ""),
                "cost_airtel_daily_1gb": costs.get("airtel_daily_1gb", {}).get("estimated_cost_rwf", ""),
                "cost_mtn_daily_1500mb": costs.get("mtn_daily_1500mb", {}).get("estimated_cost_rwf", ""),
                "cost_rura_mtn_inbundle": costs.get("rura_mtn_inbundle", {}).get("estimated_cost_rwf", ""),
                "cost_mtn_out_of_bundle": costs.get("mtn_out_of_bundle", {}).get("estimated_cost_rwf", ""),
                "cost_airtel_out_of_bundle": costs.get("airtel_out_of_bundle", {}).get("estimated_cost_rwf", ""),
                "banner_found": agg.get("banner_found", False),
                "banner_interacted": agg.get("banner_interacted", False),
            }
            writer.writerow(row)
    log.info(f"Summary CSV written → {csv_path}")


# ---------------------------------------------------------------------------
# REQ 8 — End-of-run summary
# ---------------------------------------------------------------------------

def write_run_summary(
    output_root: Path,
    all_condition_aggs: List[Dict[str, Any]],
    all_sites: List[Dict[str, Any]],
    vantage: Dict[str, Any],
) -> None:
    """
    Generate and write a JSON summary with:
      - Run metadata (vantage point, timestamp)
      - Sites with full data / partial data / failed (counts must add to len(all_sites))
      - Number of site-condition pairs with ≥1 successful run
      - banner_found counts across all runs
    """
    total_sites = len(all_sites)
    domain_to_conds: Dict[str, Dict[str, int]] = {}

    for agg in all_condition_aggs:
        d = agg["domain"]
        if d not in domain_to_conds:
            domain_to_conds[d] = {}
        domain_to_conds[d][agg["condition"]] = agg.get("runs_completed", 0)

    full_sites: List[str] = []     # all 3 conditions have ≥1 successful run
    partial_sites: List[str] = []  # 1–2 conditions have ≥1 successful run
    failed_sites: List[str] = []   # 0 conditions have any successful run

    for site in all_sites:
        d = site["domain"]
        conds = domain_to_conds.get(d, {})
        conditions_with_data = sum(1 for v in conds.values() if v > 0)
        if conditions_with_data == len(CONDITIONS):
            full_sites.append(d)
        elif conditions_with_data > 0:
            partial_sites.append(d)
        else:
            failed_sites.append(d)

    pairs_with_data = sum(
        1 for agg in all_condition_aggs if agg.get("runs_completed", 0) > 0
    )

    banner_found_count = sum(
        1 for agg in all_condition_aggs if agg.get("banner_found", False)
    )
    banner_interacted_count = sum(
        1 for agg in all_condition_aggs if agg.get("banner_interacted", False)
    )

    summary = {
        "vantage_point": vantage,
        "total_sites": total_sites,
        "sites_full_data": {"count": len(full_sites), "domains": full_sites},
        "sites_partial_data": {"count": len(partial_sites), "domains": partial_sites},
        "sites_failed": {"count": len(failed_sites), "domains": failed_sites},
        "site_condition_pairs_with_data": pairs_with_data,
        "total_site_condition_pairs": total_sites * len(CONDITIONS),
        "banner_found_condition_count": banner_found_count,
        "banner_interacted_condition_count": banner_interacted_count,
        "conditions": CONDITIONS,
    }

    assert len(full_sites) + len(partial_sites) + len(failed_sites) == total_sites, (
        "Site category counts do not add up to total_sites — logic error"
    )

    summary_path = output_root / "run_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.info(f"Run summary written → {summary_path}")

    print("\n" + "=" * 60)
    print("RUN SUMMARY")
    print("=" * 60)
    print(f"  Total sites          : {total_sites}")
    print(f"  Full data            : {len(full_sites)}")
    print(f"  Partial data         : {len(partial_sites)}")
    print(f"  Failed (0 runs OK)   : {len(failed_sites)}")
    print(f"  Site×condition pairs with data: {pairs_with_data} / {total_sites * len(CONDITIONS)}")
    print(f"  banner_found (condition-aggs) : {banner_found_count}")
    print(f"  banner_interacted             : {banner_interacted_count}")
    if failed_sites:
        print(f"  Failed sites: {', '.join(failed_sites)}")
    print("=" * 60 + "\n")


# ---------------------------------------------------------------------------
# REQ 5 — Per-site repetition counts
# ---------------------------------------------------------------------------

# Default repetitions for all sites. Override per domain in PER_SITE_REPS.
REPETITIONS = 3

# Sites that require more repetitions for statistical stability.
# Configurable here without touching REPETITIONS.
PER_SITE_REPS: Dict[str, int] = {
    "cnn.com":    5,
    "ktpress.rw": 5,
}


def reps_for_site(site: Dict[str, Any]) -> int:
    """Return the number of repetitions configured for this site."""
    return PER_SITE_REPS.get(site["domain"], REPETITIONS)


# ---------------------------------------------------------------------------
# Experiment loop
# ---------------------------------------------------------------------------

CONDITIONS = ["Initial_Load", "Rejected", "Accepted"]


async def run_site(
    site: Dict[str, Any],
    output_dirs: Dict[str, Path],
    run_log_path: Path,
    timeout_ms: int = 30000,
    fresh: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Run all 3 conditions × N repetitions for one site.
    Returns (final_site_agg, list_of_condition_aggs).
    """
    condition_aggs: Dict[str, Dict[str, Any]] = {}
    condition_agg_list: List[Dict[str, Any]] = []
    n_reps = reps_for_site(site)

    for condition in CONDITIONS:
        log.info(f"=== {site['domain']} | {condition} ===")
        runs: List[Dict[str, Any]] = []

        for rep in range(1, n_reps + 1):
            log.info(f"  {site['domain']} | {condition} | run {rep}/{n_reps}")
            result = await run_single_with_retry(
                site, condition, rep, output_dirs, run_log_path, timeout_ms,
                fresh=fresh,
            )
            runs.append(result)

        cond_agg = aggregate_condition_runs(runs, site, condition)
        agg_path = (
            output_dirs["aggregated"]
            / f"{site['domain'].replace('.', '_')}_{condition}_aggregated.json"
        )
        agg_path.write_text(json.dumps(cond_agg, indent=2), encoding="utf-8")
        log.info(
            f"  Aggregated [{condition}]: tracker_share={cond_agg['tracker_share_pct_mean']:.2f}% "
            f"(±{cond_agg['tracker_share_pct_stdev']:.2f}), "
            f"runs OK={cond_agg['runs_completed']}/FAIL={cond_agg['runs_failed']}"
        )

        condition_aggs[condition] = cond_agg
        condition_agg_list.append(cond_agg)

    site_agg = aggregate_site_conditions(condition_aggs, site)
    site_agg_path = (
        output_dirs["aggregated"]
        / f"{site['domain'].replace('.', '_')}_final_aggregated.json"
    )
    site_agg_path.write_text(json.dumps(site_agg, indent=2), encoding="utf-8")

    return site_agg, condition_agg_list


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# --reclassify mode: re-apply tracker lists to saved session 1 HARs
# ---------------------------------------------------------------------------

async def run_reclassify(
    src_dir: Path,
    output_root: Path,
    radar_dir: Path,
    easyprivacy_cache: Path,
) -> None:
    """
    Re-read saved HAR files and per-run summary JSONs from src_dir,
    re-classify every request using the pinned tracker lists, and write new
    summary JSONs + CSV + side-by-side comparison to output_root.

    Does NOT modify src_dir. Does NOT open any browsers.
    Does NOT re-fetch any network data.

    Pass conditions: src_dir must contain hars/ and logs/ subdirs.
    --blocklist-dir must be provided so lists are pinned (no_fetch=True).
    """
    global TRACKER_DOMAINS
    TRACKER_DOMAINS, list_meta = build_tracker_domains(
        easyprivacy_cache, radar_dir, no_fetch=True
    )
    ep_sha = list_meta.get("easyprivacy", {}).get("sha256", "unknown")
    ep_rules = list_meta.get("easyprivacy", {}).get("rule_count", 0)
    log.info(f"Reclassify: EasyPrivacy SHA256={ep_sha[:16]}… rules={ep_rules:,}")

    hars_dir = src_dir / "hars"
    logs_dir = src_dir / "logs"
    if not hars_dir.exists() or not logs_dir.exists():
        log.error(f"--reclassify-src must contain hars/ and logs/ subdirs: {src_dir}")
        return

    output_root.mkdir(parents=True, exist_ok=True)
    out_logs = output_root / "logs"
    out_logs.mkdir(exist_ok=True)

    # Collect all per-run summary JSONs from the source
    summary_files = sorted(logs_dir.glob("*_summary.json"))
    log.info(f"Reclassify: found {len(summary_files)} per-run summaries in {logs_dir}")

    all_new_summaries: List[Dict[str, Any]] = []

    for sf in summary_files:
        try:
            old = json.loads(sf.read_bytes())
        except Exception as exc:
            log.warning(f"Could not read {sf}: {exc}")
            continue

        domain = old.get("domain", "")
        condition = old.get("condition", "")
        url = old.get("target_url", old.get("actual_url", ""))
        page_domain = old.get("page_domain", "") or extract_etld_plus_one(url)

        # Find corresponding HAR
        har_name = sf.name.replace("_summary.json", ".har")
        har_path = hars_dir / har_name
        if not har_path.exists():
            log.debug(f"No HAR for {sf.name} — skipping")
            continue

        # Parse HAR directly — do not call run_single (no browser needed)
        try:
            har_data = json.loads(har_path.read_bytes())
        except Exception as exc:
            log.warning(f"Could not parse HAR {har_path}: {exc}")
            continue

        entries = har_data.get("log", {}).get("entries", [])
        if not entries or len(entries) <= 1:
            # Stub HAR from a failed run — skip
            continue

        # Re-build request list from HAR entries using pinned lists
        new_requests: List[Dict[str, Any]] = []
        for entry in entries:
            req_url = entry.get("request", {}).get("url", "")
            if not req_url:
                continue
            response = entry.get("response", {})
            status = response.get("status", 0)
            resource_type = entry.get("_resourceType", "other")

            # Byte accounting: same logic as _enrich_from_har
            transfer_size = entry.get("_transferSize", response.get("_transferSize"))
            body_size = response.get("bodySize", -1)
            content_size = response.get("content", {}).get("size", -1)

            if transfer_size is not None and transfer_size >= 0:
                byte_val = transfer_size
                byte_src = "har_transfer_size"
            elif transfer_size == -1:
                byte_val = 0
                byte_src = "har_cached"
            elif body_size >= 0:
                byte_val = body_size
                byte_src = "har_body_size"
            elif content_size >= 0:
                byte_val = content_size
                byte_src = "har_content_size"
            else:
                # Fall back to content-length header
                headers = {h["name"].lower(): h["value"]
                           for h in response.get("headers", [])}
                cl = headers.get("content-length", "0")
                byte_val = int(cl) if cl.strip().isdigit() else 0
                byte_src = "header_fallback"

            new_requests.append({
                "url": req_url,
                "domain": extract_etld_plus_one(req_url),
                "resource_type": resource_type,
                "status": status,
                "bytes": byte_val,
                "bytes_source": byte_src,
                "is_third_party_tracker": is_third_party_tracker(req_url, page_domain),
            })

        total_bytes = sum(r["bytes"] for r in new_requests)
        tracker_reqs = [r for r in new_requests if r["is_third_party_tracker"]]
        tracker_bytes = sum(r["bytes"] for r in tracker_reqs)
        tracker_share = (tracker_bytes / total_bytes * 100) if total_bytes > 0 else 0.0

        new_summary = dict(old)  # copy all original fields
        new_summary["reclassified"] = True
        new_summary["reclassify_ep_sha256"] = ep_sha
        new_summary["reclassify_ep_rules"] = ep_rules
        new_summary["reclassify_tracker_radar_files"] = list_meta.get(
            "tracker_radar", {}
        ).get("file_count", 0)
        # Old values (preserved for comparison)
        new_summary["old_total_bytes"] = old.get("total_bytes", 0)
        new_summary["old_tracker_bytes"] = old.get("tracker_bytes", 0)
        new_summary["old_tracker_share_pct"] = old.get("tracker_share_pct", 0.0)
        # New values
        new_summary["total_bytes"] = total_bytes
        new_summary["total_requests"] = len(new_requests)
        new_summary["tracker_requests"] = len(tracker_reqs)
        new_summary["tracker_bytes"] = tracker_bytes
        new_summary["tracker_share_pct"] = round(tracker_share, 2)
        new_summary["delta_tracker_share_pct"] = round(
            tracker_share - old.get("tracker_share_pct", 0.0), 2
        )

        out_path = out_logs / sf.name
        out_path.write_text(json.dumps(new_summary, indent=2), encoding="utf-8")
        all_new_summaries.append(new_summary)

    # --- Aggregate and produce comparison ---
    # Group by (domain, condition)
    from collections import defaultdict
    groups: Dict[Tuple[str, str], List[Dict]] = defaultdict(list)
    for s in all_new_summaries:
        groups[(s["domain"], s["condition"])].append(s)

    comparison_rows: List[Dict[str, Any]] = []
    for (domain, condition), runs in sorted(groups.items()):
        ok_runs = [r for r in runs if r.get("status", "").startswith("SUCCESS")]
        if not ok_runs:
            continue
        import statistics as _stats
        old_share_vals = [r["old_tracker_share_pct"] for r in ok_runs]
        new_share_vals = [r["tracker_share_pct"] for r in ok_runs]
        comparison_rows.append({
            "domain": domain,
            "condition": condition,
            "runs": len(ok_runs),
            "old_tracker_share_pct_mean": round(_stats.mean(old_share_vals), 4),
            "new_tracker_share_pct_mean": round(_stats.mean(new_share_vals), 4),
            "delta_mean": round(
                _stats.mean(new_share_vals) - _stats.mean(old_share_vals), 4
            ),
        })

    # Write comparison JSON
    comp_path = output_root / "reclassify_comparison.json"
    comp_meta = {
        "source": str(src_dir),
        "ep_sha256": ep_sha,
        "ep_rules": ep_rules,
        "ep_list_header": list_meta.get("easyprivacy", {}).get("list_header", ""),
        "tracker_radar_files": list_meta.get("tracker_radar", {}).get("file_count", 0),
        "runs_reclassified": len(all_new_summaries),
        "comparison": comparison_rows,
    }
    comp_path.write_text(json.dumps(comp_meta, indent=2), encoding="utf-8")

    # Write comparison CSV
    csv_path = output_root / "reclassify_comparison.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        import csv as _csv
        writer = _csv.DictWriter(f, fieldnames=[
            "domain", "condition", "runs",
            "old_tracker_share_pct_mean", "new_tracker_share_pct_mean", "delta_mean",
        ])
        writer.writeheader()
        writer.writerows(comparison_rows)

    # Print side-by-side table
    print(f"\n{'='*80}")
    print(f"RECLASSIFY COMPARISON  |  EasyPrivacy {ep_sha[:16]}… ({ep_rules:,} rules)")
    print(f"{'='*80}")
    print(f"{'Domain':<22} {'Condition':<14} {'Old %':>7} {'New %':>7} {'Δ':>7}  Runs")
    print(f"{'-'*22} {'-'*14} {'-'*7} {'-'*7} {'-'*7}  ----")
    for row in comparison_rows:
        print(
            f"{row['domain']:<22} {row['condition']:<14} "
            f"{row['old_tracker_share_pct_mean']:>7.2f} "
            f"{row['new_tracker_share_pct_mean']:>7.2f} "
            f"{row['delta_mean']:>+7.2f}  {row['runs']}"
        )
    print(f"{'='*80}")
    print(f"Runs reclassified : {len(all_new_summaries)}")
    print(f"Output            : {output_root.resolve()}")
    print(f"{'='*80}\n")

    log.info(f"Reclassify complete: {len(all_new_summaries)} runs → {output_root}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Tracker measurement tool — Paying to Be Watched"
    )
    parser.add_argument(
        "--sites",
        default="data/sites.json",
        help="Path to sites.json (default: data/sites.json)",
    )
    parser.add_argument(
        "--output",
        default="tracker_results/",
        help="Output root directory (default: tracker_results/)",
    )
    parser.add_argument(
        "--tracker-radar",
        default="data/domains/",
        dest="tracker_radar",
        help="Path to DuckDuckGo Tracker Radar domains/ folder (default: data/domains/)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        dest="dry_run",
        help="Verify paths and print run plan without opening any browsers",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30000,
        help="Navigation timeout in ms (default: 30000)",
    )
    # Banner validation
    parser.add_argument(
        "--validate-banner",
        action="store_true",
        dest="validate_banner",
        help=(
            "Run banner detector validation against 8 local CMP fixture pages. "
            "Saves screenshots to <output>/banner_validation/. "
            "Halts with a non-zero exit code if any fixture fails. "
            "Override with --validate-url for a single external URL."
        ),
    )
    parser.add_argument(
        "--validate-url",
        default="",
        dest="validate_url",
        help=(
            "Single external URL to probe instead of the local fixture pages. "
            "Only used when --validate-banner is also set."
        ),
    )
    # Blocklist pinning — point at session 1 lists to guarantee version parity
    parser.add_argument(
        "--blocklist-dir",
        default="",
        dest="blocklist_dir",
        help=(
            "Path to a directory containing a pinned easyprivacy_domains.txt file. "
            "When set, EasyPrivacy is loaded from that file and never re-fetched "
            "(guarantees list version parity across sessions). "
            "The SHA-256 and rule count are written into run metadata. "
            "Example: --blocklist-dir tracker_results/blocklists"
        ),
    )
    parser.add_argument(
        "--site-ids",
        default="",
        dest="site_ids",
        help=(
            "Comma-separated list of site IDs to run (e.g. --site-ids 6,7,8,12). "
            "When set, only sites whose 'id' field matches are processed; "
            "all others are skipped. Leave empty to run all sites (default)."
        ),
    )
    parser.add_argument(
        "--reclassify",
        action="store_true",
        dest="reclassify",
        help=(
            "Re-read saved HAR files and per-run summary JSONs from --reclassify-src, "
            "apply the pinned tracker lists (--blocklist-dir required), and write new "
            "summary JSONs + CSV to --output without opening any browsers or modifying "
            "the source directory. Requires --reclassify-src and --blocklist-dir."
        ),
    )
    parser.add_argument(
        "--reclassify-src",
        default="tracker_results",
        dest="reclassify_src",
        help=(
            "Source results directory for --reclassify mode "
            "(default: tracker_results). Must contain hars/ and logs/ subdirs."
        ),
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        dest="fresh",
        help=(
            "Ignore existing per-run summaries and re-run everything from scratch. "
            "Default behaviour is to resume: skip runs whose summary JSON has "
            "run_status=success and whose HAR file is > 10 KB."
        ),
    )
    return parser.parse_args()


def setup_output_dirs(output_root: Path) -> Dict[str, Path]:
    dirs = {
        "root": output_root,
        "hars": output_root / "hars",
        "logs": output_root / "logs",
        "aggregated": output_root / "aggregated",
        "blocklists": output_root / "blocklists",
        "banner_validation": output_root / "banner_validation",
        "screenshots": output_root / "screenshots",  # B4: per-run post-settling screenshots
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return dirs


def setup_logging(output_root: Path) -> None:
    fmt = "%(asctime)s [%(levelname)s] %(message)s"
    logging.basicConfig(level=logging.INFO, format=fmt)
    root_logger = logging.getLogger()
    fh = logging.FileHandler(output_root / "run_log.txt", encoding="utf-8")
    fh.setFormatter(logging.Formatter(fmt))
    root_logger.addHandler(fh)
    # R2: tee all print() output to run_log.txt so the console and log file stay in sync
    import sys as _sys
    _log_file = open(output_root / "run_log.txt", "a", encoding="utf-8")
    class _Tee:
        def __init__(self, *streams): self._s = streams
        def write(self, d):
            for s in self._s: s.write(d)
        def flush(self):
            for s in self._s: s.flush()
        def fileno(self): return self._s[0].fileno()
    _sys.stdout = _Tee(_sys.__stdout__, _log_file)
    _sys.stderr = _Tee(_sys.__stderr__, _log_file)


# ---------------------------------------------------------------------------
# R2 — Keep Windows awake during the run (SetThreadExecutionState)
# ---------------------------------------------------------------------------

def _keep_awake_start() -> None:
    """Prevent Windows from sleeping during the run. Safe no-op on non-Windows."""
    try:
        import ctypes
        ES_CONTINUOUS       = 0x80000000
        ES_SYSTEM_REQUIRED  = 0x00000001
        ES_DISPLAY_REQUIRED = 0x00000002
        ctypes.windll.kernel32.SetThreadExecutionState(
            ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
        )
        log.info("SetThreadExecutionState: system will not sleep during run")
    except Exception as exc:
        log.warning(f"Could not set thread execution state: {exc}")


def _keep_awake_stop() -> None:
    """Release the keep-awake flag."""
    try:
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)  # ES_CONTINUOUS only
        log.info("SetThreadExecutionState: released")
    except Exception:
        pass


# ---------------------------------------------------------------------------
# R3 — Pre-run checks
# ---------------------------------------------------------------------------

def _check_power() -> bool:
    """Return True if plugged in. Warn on battery."""
    try:
        import ctypes
        class _PWR(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                        ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                        ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
        s = _PWR()
        ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s))
        return s.ACLineStatus != 0   # 0 = battery, 1 = AC, 255 = unknown
    except Exception:
        return True  # unknown → assume OK on non-Windows


def _check_vantage_rw() -> Tuple[bool, str, str]:
    """Call ipinfo.io. Returns (country_is_RW, country, org)."""
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/json",
            headers={"Accept": "application/json", "User-Agent": "tracker-measurement/2"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        return data.get("country", "") == "RW", data.get("country", ""), data.get("org", "")
    except Exception as exc:
        return False, "ERROR", str(exc)


PINNED_SHA256 = "9A004D4AF9CFA6E494E3EAE4EFBEA5FAA217C449C145D968EC105B15C82D9588"


async def run_prerun_checks(
    output_root: Path,
    blocklist_dir: str,
    timeout_ms: int,
) -> bool:
    """
    R3: Four pre-flight checks. Returns True only if all pass.
      1. Power: plugged in? Prompt if on battery.
      2. Connectivity: ipinfo.io returns country=RW.
      3. Pinned EasyPrivacy SHA-256 matches PINNED_SHA256.
      4. --validate-banner passes 8/8 fixtures.
    """
    import sys
    all_ok = True

    print("\n" + "=" * 60)
    print("PRE-RUN CHECKS")
    print("=" * 60)

    # 1. Power
    plugged_in = _check_power()
    print(f"\n[1] Power : {'✓ AC/plugged in' if plugged_in else '⚠ BATTERY'}")
    if not plugged_in:
        print("    WARNING: running on battery. The laptop may sleep mid-run.")
        resp = input("    Continue on battery? [y/N] ").strip().lower()
        if resp != "y":
            print("    Aborted.")
            all_ok = False

    # 2. Vantage
    vantage_ok, country, org = _check_vantage_rw()
    mtn_in_org = "MTN" in org.upper()
    print(f"\n[2] Vantage : country={country}  org={org}")
    if not vantage_ok:
        print(f"    FAIL: expected country=RW, got {country!r}")
        all_ok = False
    elif not mtn_in_org:
        print(f"    WARN: org does not contain 'MTN' — confirm this is the correct vantage point")
    else:
        print("    ✓ country=RW, org=MTN confirmed")

    # 3. Pinned SHA-256
    if blocklist_dir.strip():
        ep_path = Path(blocklist_dir.strip()) / "easyprivacy_domains.txt"
        if ep_path.exists():
            actual_sha = _sha256_file(ep_path).upper()
            sha_ok = actual_sha == PINNED_SHA256
            print(f"\n[3] EasyPrivacy SHA-256 : {actual_sha[:20]}…  [{'✓' if sha_ok else '✗ MISMATCH'}]")
            if not sha_ok:
                print(f"    Expected : {PINNED_SHA256}")
                print(f"    Got      : {actual_sha}")
                all_ok = False
        else:
            print(f"\n[3] EasyPrivacy SHA-256 : FILE NOT FOUND at {ep_path}")
            all_ok = False
    else:
        print("\n[3] EasyPrivacy SHA-256 : SKIP (no --blocklist-dir)")

    # 4. Banner validator
    print(f"\n[4] Banner validator :")
    val_ok = await run_banner_validation(output_root / "banner_validation", timeout_ms)
    if not val_ok:
        all_ok = False

    print("\n" + "=" * 60)
    if all_ok:
        print("ALL PRE-RUN CHECKS PASSED — starting measurement run")
    else:
        print("ONE OR MORE PRE-RUN CHECKS FAILED — run aborted")
    print("=" * 60 + "\n")
    return all_ok


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

async def main() -> None:
    import sys
    args = parse_args()

    sites_path = Path(args.sites)
    output_root = Path(args.output)
    radar_dir = Path(args.tracker_radar)

    output_dirs = setup_output_dirs(output_root)
    setup_logging(output_root)

    run_log_path = output_root / "run_log.txt"

    # Validate input paths
    if not sites_path.exists():
        log.error(f"sites.json not found: {sites_path}")
        return
    if not radar_dir.exists():
        log.error(f"Tracker Radar directory not found: {radar_dir}")
        return

    sites: List[Dict[str, Any]] = json.loads(sites_path.read_bytes())
    log.info(f"Loaded {len(sites)} sites from {sites_path}")

    # --site-ids filter
    if args.site_ids.strip():
        requested_ids: set = {int(x.strip()) for x in args.site_ids.split(",") if x.strip().isdigit()}
        sites = [s for s in sites if s["id"] in requested_ids]
        log.info(f"--site-ids filter active: running {len(sites)} site(s) — {[s['domain'] for s in sites]}")

    # Standalone modes
    if args.validate_banner:
        ok = await run_banner_validation(
            output_dirs["banner_validation"], args.timeout, override_url=args.validate_url,
        )
        if not ok:
            sys.exit(1)
        return

    if args.reclassify:
        if not args.blocklist_dir.strip():
            log.error("--reclassify requires --blocklist-dir.")
            sys.exit(1)
        await run_reclassify(
            src_dir=Path(args.reclassify_src),
            output_root=Path(args.output),
            radar_dir=radar_dir,
            easyprivacy_cache=Path(args.blocklist_dir.strip()) / "easyprivacy_domains.txt",
        )
        return

    # Build tracker domain set
    no_fetch = bool(args.blocklist_dir.strip())
    if no_fetch:
        easyprivacy_cache = Path(args.blocklist_dir.strip()) / "easyprivacy_domains.txt"
        log.info(f"--blocklist-dir active: EasyPrivacy pinned to {easyprivacy_cache}")
    else:
        easyprivacy_cache = output_dirs["blocklists"] / "easyprivacy_domains.txt"

    global TRACKER_DOMAINS
    TRACKER_DOMAINS, list_meta = build_tracker_domains(easyprivacy_cache, radar_dir, no_fetch=no_fetch)

    # REQ 2 — vantage-point metadata
    vantage = collect_vantage_point()
    vantage["list_versions"] = list_meta
    vantage_path = output_root / "vantage_point.json"
    vantage_path.write_text(json.dumps(vantage, indent=2), encoding="utf-8")
    ep_sha = list_meta.get("easyprivacy", {}).get("sha256", "unknown")
    ep_rules = list_meta.get("easyprivacy", {}).get("rule_count", 0)
    log.info(f"EasyPrivacy SHA256={ep_sha[:16]}… rules={ep_rules:,} no_fetch={no_fetch}")

    if args.dry_run:
        print("\n=== DRY RUN — no browsers will be opened ===\n")
        print(f"Sites file    : {sites_path.resolve()}")
        print(f"Output dir    : {output_root.resolve()}")
        print(f"Tracker Radar : {radar_dir.resolve()}")
        print(f"EasyPrivacy   : {easyprivacy_cache.resolve()}  [pinned={no_fetch}]")
        print(f"EasyPrivacy SHA256 : {ep_sha}")
        print(f"EasyPrivacy rules  : {ep_rules:,}")
        print(f"Tracker domains loaded: {len(TRACKER_DOMAINS):,}")
        print(f"Sites to process: {len(sites)}")
        print(f"Conditions: {CONDITIONS}")
        print(f"Default repetitions: {REPETITIONS}  |  Per-site overrides: {PER_SITE_REPS}")
        total_runs = sum(reps_for_site(s) * len(CONDITIONS) for s in sites)
        print(f"Total browser sessions: {total_runs}  |  --fresh={args.fresh}")
        print(f"Vantage point: {vantage}")
        print(f"\nSite list:")
        for s in sites:
            print(f"  [{s['id']:2d}] {s['domain']:<30s} {s['category']:<12s} reps={reps_for_site(s)}")
        print("\n=== DRY RUN COMPLETE — paths OK ===")
        return

    # R3: Pre-run checks (skipped for --fresh=False dry-runs; always run before live measurement)
    if not getattr(args, 'skip_prerun_checks', False):
        checks_ok = await run_prerun_checks(output_root, args.blocklist_dir, args.timeout)
        if not checks_ok:
            sys.exit(1)

    # R2: Keep Windows awake
    _keep_awake_start()
    run_start_time = datetime.now(timezone.utc)
    log.info(f"Run started: {run_start_time.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    all_condition_aggs: List[Dict[str, Any]] = []
    # R4: progress counters
    total_planned = sum(reps_for_site(s) * len(CONDITIONS) for s in sites)
    runs_done = 0; runs_skipped = 0; runs_failed = 0
    PROGRESS_EVERY = 22   # print a progress line every N completed runs

    try:
        for site in sites:
            log.info(f"\n{'='*60}")
            log.info(f"Processing site {site['id']}/{len(sites)}: {site['domain']}")
            log.info(f"{'='*60}")

            try:
                _site_agg, cond_aggs = await run_site(
                    site, output_dirs, run_log_path, args.timeout,
                    fresh=args.fresh,
                )
                all_condition_aggs.extend(cond_aggs)
                # Update progress counters from the returned run summaries
                for cond_agg in cond_aggs:
                    for run_sum in cond_agg.get("run_summaries", []):
                        rs = run_sum.get("run_status", "")
                        if run_sum.get("skipped"):
                            runs_skipped += 1
                        elif rs == "success":
                            runs_done += 1
                        else:
                            runs_failed += 1
                        total_so_far = runs_done + runs_skipped + runs_failed
                        if total_so_far % PROGRESS_EVERY == 0 and total_so_far > 0:
                            remaining = total_planned - total_so_far
                            print(
                                f"[PROGRESS] {total_so_far}/{total_planned} runs  "
                                f"done={runs_done} skipped={runs_skipped} "
                                f"failed={runs_failed} remaining={remaining}"
                            )
            except Exception as exc:
                log.error(f"Unexpected error processing site {site['domain']}: {exc}")
                for condition in CONDITIONS:
                    all_condition_aggs.append({
                        "site_id": site["id"],
                        "domain": site["domain"],
                        "category": site.get("category", ""),
                        "target_url": site["url"],
                        "condition": condition,
                        "total_bytes_mean": 0.0,
                        "tracker_bytes_mean": 0.0,
                        "tracker_share_pct_mean": 0.0,
                        "tracker_share_pct_stdev": 0.0,
                        "runs_completed": 0,
                        "runs_failed": reps_for_site(site),
                        "banner_found": False,
                        "banner_interacted": False,
                        "cost_estimates": _compute_cost_estimates(0.0),
                    })

    finally:
        # R2: always release keep-awake and log timing
        _keep_awake_stop()
        run_end_time = datetime.now(timezone.utc)
        duration_s = (run_end_time - run_start_time).total_seconds()
        log.info(
            f"Run ended: {run_end_time.strftime('%Y-%m-%dT%H:%M:%SZ')}  "
            f"duration={duration_s:.0f}s ({duration_s/3600:.2f}h)"
        )

    # Write summary CSV
    csv_path = output_root / "results_summary.csv"
    write_summary_csv(csv_path, all_condition_aggs)

    # REQ 8 — write end-of-run summary (full/partial/failed + banner counts)
    write_run_summary(output_root, all_condition_aggs, sites, vantage)

    total_so_far = runs_done + runs_skipped + runs_failed
    print(
        f"\n[FINAL] {total_so_far}/{total_planned} runs  "
        f"done={runs_done} skipped={runs_skipped} failed={runs_failed}"
    )
    log.info("All sites complete.")


if __name__ == "__main__":
    asyncio.run(main())
