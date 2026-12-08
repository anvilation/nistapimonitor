"""Client for the NVD CVE API 2.0."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import requests

log = logging.getLogger(__name__)

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
PAGE_SIZE = 2000  # NVD maximum
MAX_RANGE = timedelta(days=119)  # NVD rejects date ranges over 120 days
RETRY_STATUSES = {403, 429, 500, 502, 503, 504}  # NVD signals rate limiting with 403
MAX_ATTEMPTS = 5


class NvdError(RuntimeError):
    pass


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")


class NvdClient:
    def __init__(self, api_key: str | None = None, timeout: float = 60,
                 session: requests.Session | None = None, sleep=time.sleep):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "nvd-monitor/1.0")
        if api_key:
            self.session.headers["apiKey"] = api_key
        # Public limits: 5 requests / 30s without a key, 50 / 30s with one.
        self.min_interval = 0.6 if api_key else 6.0
        self.timeout = timeout
        self._sleep = sleep
        self._last_request = 0.0

    def _get(self, params: dict[str, Any], url: str = BASE_URL) -> dict[str, Any]:
        for attempt in range(MAX_ATTEMPTS):
            wait = self.min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                self._sleep(wait)
            self._last_request = time.monotonic()
            backoff = min(60, 6 * 2 ** attempt)
            try:
                resp = self.session.get(url, params=params, timeout=self.timeout)
            except requests.RequestException as exc:
                log.warning("NVD request failed (%s); retrying in %ss", exc, backoff)
                self._sleep(backoff)
                continue
            if resp.status_code in RETRY_STATUSES:
                log.warning("NVD returned %s; retrying in %ss", resp.status_code, backoff)
                self._sleep(backoff)
                continue
            if not resp.ok:
                raise NvdError(f"NVD returned {resp.status_code}: "
                               f"{resp.headers.get('message') or resp.text[:200]}")
            return resp.json()
        raise NvdError(f"NVD request failed after {MAX_ATTEMPTS} attempts")

    def iter_cves(self, start: datetime, end: datetime,
                  date_field: str = "lastMod") -> Iterator[dict[str, Any]]:
        """Yield raw CVE objects published (``pub``) or modified (``lastMod``) in [start, end]."""
        if date_field not in ("lastMod", "pub"):
            raise ValueError("date_field must be 'lastMod' or 'pub'")
        win_start = start
        while win_start < end:
            win_end = min(win_start + MAX_RANGE, end)
            params = {
                f"{date_field}StartDate": _fmt(win_start),
                f"{date_field}EndDate": _fmt(win_end),
                "resultsPerPage": PAGE_SIZE,
            }
            index = 0
            while True:
                data = self._get({**params, "startIndex": index})
                vulns = data.get("vulnerabilities") or []
                total = data.get("totalResults", 0)
                log.debug("Fetched %d CVEs (index %d of %d)", len(vulns), index, total)
                for item in vulns:
                    yield item["cve"]
                index += len(vulns)
                if not vulns or index >= total:
                    break
            win_start = win_end

    def search_cpes(self, keywords: str, limit: int = 100) -> tuple[int, list[tuple[str, str]]]:
        """Search the NVD CPE dictionary. Returns (total hits, [(cpeName, title)])."""
        data = self._get({"keywordSearch": keywords, "resultsPerPage": min(limit, 10000)},
                         url=CPE_URL)
        results = []
        for item in data.get("products") or []:
            c = item["cpe"]
            if c.get("deprecated"):
                continue
            title = next((t["title"] for t in c.get("titles", []) if t.get("lang") == "en"), "")
            results.append((c["cpeName"], title))
        return data.get("totalResults", len(results)), results
