"""Turn raw NVD records into CVEs and match them against alert rules."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
import logging
from typing import Any, Iterable

from . import cpe as cpe_lib
from .cpe import CpeMatch

log = logging.getLogger(__name__)

NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{}"
# Preferred order when a CVE carries several CVSS versions.
METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


@dataclass(frozen=True)
class Cve:
    id: str
    description: str
    status: str
    published: str
    last_modified: str
    score: float | None
    severity: str | None
    cvss_version: str | None
    vector: str | None
    kev: bool
    cpes: tuple[CpeMatch, ...]

    @property
    def url(self) -> str:
        return NVD_DETAIL_URL.format(self.id)

    @classmethod
    def from_nvd(cls, raw: dict[str, Any]) -> "Cve":
        description = next(
            (d["value"] for d in raw.get("descriptions", []) if d.get("lang") == "en"), "")
        score, severity, version, vector = _pick_metric(raw.get("metrics") or {})
        return cls(
            id=raw["id"],
            description=description,
            status=raw.get("vulnStatus", ""),
            published=raw.get("published", ""),
            last_modified=raw.get("lastModified", ""),
            score=score,
            severity=severity.upper() if severity else None,
            cvss_version=version,
            vector=vector,
            kev="cisaExploitAdd" in raw,
            cpes=tuple(dict.fromkeys(_iter_cpes(raw.get("configurations")))),
        )


def _pick_metric(metrics: dict[str, Any]):
    for key in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        # CVSS v2 keeps baseSeverity on the entry rather than in cvssData.
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        return data.get("baseScore"), severity, data.get("version"), data.get("vectorString")
    return None, None, None, None


def _iter_cpes(configurations):
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable") and m.get("criteria"):
                    try:
                        yield CpeMatch.from_nvd(m)
                    except ValueError:
                        log.debug("Skipping unparseable CPE %r", m["criteria"])


@dataclass
class Rule:
    """A CVE matches when it meets every criterion the rule sets.

    Within ``keywords`` and ``cpes`` any one entry is enough. ``cpes`` entries are
    CPE 2.3 names (``cpe:2.3:a:vendor:product:version:...``, wildcards allowed) or the
    shorthand ``vendor`` / ``vendor:product``.
    """
    name: str
    keywords: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    min_cvss: float | None = None
    severities: list[str] = field(default_factory=list)
    kev_only: bool = False
    _patterns: list[re.Pattern] = field(init=False, repr=False, default_factory=list)
    _cpe_patterns: list[cpe_lib.Cpe] = field(init=False, repr=False, default_factory=list)

    def __post_init__(self):
        if not (self.keywords or self.cpes or self.min_cvss is not None
                or self.severities or self.kev_only):
            raise ValueError(f"rule {self.name!r} sets no criteria")
        self._cpe_patterns = [cpe_lib.parse(c) for c in self.cpes]
        self.severities = [s.upper() for s in self.severities]
        self._patterns = [re.compile(rf"(?<!\w){re.escape(k)}(?!\w)", re.IGNORECASE)
                          for k in self.keywords]

    def matches(self, cve: Cve) -> bool:
        if self.kev_only and not cve.kev:
            return False
        if self.min_cvss is not None and (cve.score is None or cve.score < self.min_cvss):
            return False
        if self.severities and cve.severity not in self.severities:
            return False
        if self._patterns and not any(p.search(cve.description) for p in self._patterns):
            return False
        if self._cpe_patterns and not self.matched_cpes(cve):
            return False
        return True

    def matched_cpes(self, cve: Cve) -> list[CpeMatch]:
        return [c for c in cve.cpes if any(c.matches(p) for p in self._cpe_patterns)]


@dataclass
class Match:
    cve: Cve
    rules: list[str]
    cpes: list[CpeMatch] = field(default_factory=list)  # affected entries that matched a rule


def evaluate(cves: Iterable[Cve], rules: list[Rule], skip_ids=frozenset()) -> list[Match]:
    matches: dict[str, Match] = {}
    for cve in cves:
        if cve.id in skip_ids or cve.id in matches or cve.status == "Rejected":
            continue
        hit = [r for r in rules if r.matches(cve)]
        if hit:
            cpes = dict.fromkeys(c for r in hit for c in r.matched_cpes(cve))
            matches[cve.id] = Match(cve, [r.name for r in hit], list(cpes))
    return sorted(matches.values(), key=lambda m: (-(m.cve.score or 0), m.cve.id))
