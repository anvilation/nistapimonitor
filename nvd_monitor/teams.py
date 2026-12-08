"""Post CVE alerts to Microsoft Teams as Adaptive Cards via a Workflows webhook."""
from __future__ import annotations

from typing import Any

import requests

from .matching import Match

SEVERITY_COLOR = {"CRITICAL": "Attention", "HIGH": "Warning", "MEDIUM": "Accent", "LOW": "Good"}
MAX_DESCRIPTION = 500


def _cve_block(m: Match) -> dict[str, Any]:
    cve = m.cve
    score = f"{cve.severity or 'UNSCORED'} {cve.score}" if cve.score is not None else "Not yet scored"
    facts = [{"title": "Matched rules", "value": ", ".join(m.rules)},
             {"title": "Published", "value": cve.published[:10]}]
    if m.cpes:
        shown = [c.describe() for c in m.cpes[:5]]
        if len(m.cpes) > 5:
            shown.append(f"+{len(m.cpes) - 5} more")
        facts.append({"title": "Affected (matched CPE)", "value": "; ".join(shown)})
    if cve.vector:
        facts.append({"title": f"CVSS {cve.cvss_version}", "value": cve.vector})
    if cve.kev:
        facts.append({"title": "CISA KEV", "value": "Known exploited"})
    desc = cve.description
    if len(desc) > MAX_DESCRIPTION:
        desc = desc[:MAX_DESCRIPTION].rstrip() + "…"
    return {
        "type": "Container",
        "separator": True,
        "spacing": "Medium",
        "items": [
            {"type": "TextBlock", "weight": "Bolder", "wrap": True,
             "color": SEVERITY_COLOR.get(cve.severity or "", "Default"),
             "text": f"[{cve.id}]({cve.url}) · {score}"},
            {"type": "FactSet", "facts": facts},
            {"type": "TextBlock", "text": desc, "wrap": True, "isSubtle": True},
        ],
    }


def build_payload(matches: list[Match], part: int = 1, parts: int = 1) -> dict[str, Any]:
    title = f"NVD alert: {len(matches)} matching CVE{'s' if len(matches) != 1 else ''}"
    if parts > 1:
        title += f" ({part}/{parts})"
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": [{"type": "TextBlock", "text": title, "size": "Large", "weight": "Bolder",
                  "wrap": True}] + [_cve_block(m) for m in matches],
    }
    return {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
         "content": card}]}


def post(webhook_url: str, payload: dict[str, Any], timeout: float = 30,
         session: requests.Session | None = None) -> None:
    resp = (session or requests).post(webhook_url, json=payload, timeout=timeout)
    if not resp.ok:
        raise RuntimeError(f"Teams webhook returned {resp.status_code}: {resp.text[:200]}")
