"""Command-line entry point: fetch CVEs, match rules, alert Teams."""
from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

from . import cpe as cpe_lib
from . import teams
from .config import ConfigError, load_config
from .matching import Cve, evaluate
from .nvd import NvdClient, NvdError
from .state import State

log = logging.getLogger("nvd_monitor")


def parse_since(value: str, now: datetime) -> datetime:
    m = re.fullmatch(r"(\d+)([hd])", value.strip().lower())
    if m:
        n = int(m.group(1))
        return now - (timedelta(hours=n) if m.group(2) == "h" else timedelta(days=n))
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def find_cpe(words: str) -> int:
    try:
        total, results = NvdClient(api_key=os.environ.get("NVD_API_KEY") or None).search_cpes(words)
    except NvdError as exc:
        log.error("%s", exc)
        return 1
    if not results:
        print("No CPE names found.")
        return 0
    for name, title in results:
        print(f"{name}  {title}")
    products = dict.fromkeys(":".join(cpe_lib.parse(n)[:3]) for n, _ in results)
    print(f"\nShowing {len(results)} of {total}. To match every version of a product, use:")
    for p in products:
        print(f"  cpe:2.3:{p}:*:*:*:*:*:*:*:*")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nvd_monitor",
                                 description="Alert Microsoft Teams about NVD CVEs matching your rules.")
    ap.add_argument("-c", "--config", default="config.yaml")
    ap.add_argument("--since", help="look back from this point instead of the last run: "
                                    "'48h', '7d' or an ISO date")
    ap.add_argument("--dry-run", action="store_true",
                    help="print matches; do not post to Teams or update state")
    ap.add_argument("--find-cpe", metavar="WORDS",
                    help="search NVD's CPE dictionary for names to use in rules, then exit")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    load_dotenv()

    if args.find_cpe:
        return find_cpe(args.find_cpe)

    try:
        cfg = load_config(args.config)
        state = State(cfg.open_state_store())
    except ConfigError as exc:
        log.error("%s", exc)
        return 2
    if not args.dry_run and not cfg.teams_webhook_url:
        log.error("TEAMS_WEBHOOK_URL is not set (use --dry-run to test without it)")
        return 2

    now = datetime.now(timezone.utc)
    if args.since:
        start = parse_since(args.since, now)
    elif state.last_run:
        start = state.last_run - timedelta(minutes=cfg.overlap_minutes)
    else:
        start = now - timedelta(hours=cfg.initial_lookback_hours)

    log.info("Checking CVEs (%s) from %s to %s", cfg.date_field,
             start.isoformat(timespec="seconds"), now.isoformat(timespec="seconds"))
    if not cfg.nvd_api_key:
        log.info("No NVD_API_KEY set; using the slower public rate limit")

    try:
        cves = [Cve.from_nvd(raw) for raw in
                NvdClient(api_key=cfg.nvd_api_key).iter_cves(start, now, cfg.date_field)]
    except NvdError as exc:
        log.error("%s", exc)
        return 1

    matches = evaluate(cves, cfg.rules, skip_ids=state.alerted.keys())
    log.info("Fetched %d CVEs; %d new matches", len(cves), len(matches))

    if args.dry_run:
        for m in matches:
            print(f"{m.cve.id}  {m.cve.severity or '-':8} {m.cve.score or '-':>4}  "
                  f"KEV={'Y' if m.cve.kev else 'N'}  [{', '.join(m.rules)}]  {m.cve.url}")
            for c in m.cpes:
                print(f"    {c.describe()}")
        return 0

    size = max(1, cfg.max_per_message)
    chunks = [matches[i:i + size] for i in range(0, len(matches), size)]
    for n, chunk in enumerate(chunks, 1):
        try:
            teams.post(cfg.teams_webhook_url, teams.build_payload(chunk, n, len(chunks)))
        except Exception as exc:  # leave last_run alone so the next run retries
            log.error("Posting to Teams failed: %s", exc)
            state.save()
            return 1
        state.mark_alerted((m.cve.id for m in chunk), now)
        state.save()
        log.info("Posted Teams message %d/%d", n, len(chunks))

    state.last_run = now
    state.prune(now, cfg.dedupe_days)
    state.save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
