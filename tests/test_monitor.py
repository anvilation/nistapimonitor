from datetime import datetime, timedelta, timezone

import pytest

from nvd_monitor import teams
from nvd_monitor.matching import Cve, Rule, evaluate
from nvd_monitor.nvd import NvdClient
from nvd_monitor.state import State


def raw_cve(cve_id="CVE-2026-0001", desc="A flaw in OpenSSL allows RCE.", score=9.8,
            severity="CRITICAL", kev=False, cpe="cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
            status="Analyzed"):
    raw = {
        "id": cve_id, "vulnStatus": status, "published": "2026-12-01T10:00:00.000",
        "lastModified": "2026-12-02T10:00:00.000",
        "descriptions": [{"lang": "es", "value": "otro"}, {"lang": "en", "value": desc}],
        "metrics": {}, "configurations": [],
    }
    if score is not None:
        raw["metrics"]["cvssMetricV31"] = [
            {"source": "x", "type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 1.0,
                                                              "baseSeverity": "LOW"}},
            {"source": "nvd", "type": "Primary", "cvssData": {
                "version": "3.1", "baseScore": score, "baseSeverity": severity,
                "vectorString": "CVSS:3.1/AV:N"}},
        ]
    if cpe:
        raw["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}]
    if kev:
        raw["cisaExploitAdd"] = "2026-12-03"
    return raw


def test_parse_prefers_primary_and_english():
    cve = Cve.from_nvd(raw_cve())
    assert cve.score == 9.8 and cve.severity == "CRITICAL"
    assert cve.description.startswith("A flaw")
    assert [c.criteria for c in cve.cpes] == ["cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"]


def test_v2_severity_on_entry():
    raw = raw_cve(score=None)
    raw["metrics"]["cvssMetricV2"] = [{"type": "Primary", "baseSeverity": "HIGH",
                                       "cvssData": {"version": "2.0", "baseScore": 7.5}}]
    cve = Cve.from_nvd(raw)
    assert (cve.score, cve.severity) == (7.5, "HIGH")


@pytest.mark.parametrize("rule,expected", [
    (dict(keywords=["openssl"]), True),
    (dict(keywords=["open"]), False),                 # whole words only
    (dict(cpes=["openssl:openssl"]), True),
    (dict(cpes=["openssl"]), True),                   # vendor only
    (dict(cpes=["openssl:openssl_fips"]), False),
    (dict(cpes=["cpe:2.3:a:openssl"]), True),          # partial name, rest padded with *
    (dict(cpes=["cpe:2.3:o:openssl"]), False),         # wrong part
    (dict(cpes=["cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"]), True),
    (dict(cpes=["cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"]), False),
    (dict(cpes=["cpe:2.3:a:openssl:openssl:3.0.*"]), True),
    (dict(min_cvss=9.0), True),
    (dict(min_cvss=9.9), False),
    (dict(severities=["high"]), False),
    (dict(kev_only=True), False),
    (dict(keywords=["openssl"], min_cvss=10), False),  # all criteria must hold
])
def test_rule_matching(rule, expected):
    assert Rule(name="r", **rule).matches(Cve.from_nvd(raw_cve())) is expected


def test_unscored_cve_fails_min_cvss():
    assert not Rule(name="r", min_cvss=1).matches(Cve.from_nvd(raw_cve(score=None)))


def test_empty_rule_rejected():
    with pytest.raises(ValueError):
        Rule(name="empty")


def test_evaluate_skips_rejected_seen_and_sorts():
    cves = [Cve.from_nvd(raw_cve("CVE-1", score=5.0, severity="MEDIUM")),
            Cve.from_nvd(raw_cve("CVE-2", score=9.0)),
            Cve.from_nvd(raw_cve("CVE-3", status="Rejected")),
            Cve.from_nvd(raw_cve("CVE-4"))]
    rules = [Rule(name="a", keywords=["openssl"]), Rule(name="b", min_cvss=8)]
    out = evaluate(cves, rules, skip_ids={"CVE-4"})
    assert [m.cve.id for m in out] == ["CVE-2", "CVE-1"]
    assert out[0].rules == ["a", "b"]


class FakeResp:
    def __init__(self, status, data=None):
        self.status_code, self._data, self.ok, self.headers, self.text = (
            status, data, 200 <= status < 300, {}, "")

    def json(self):
        return self._data


class FakeSession:
    def __init__(self, responses):
        self.responses, self.calls, self.headers = list(responses), [], {}

    def get(self, url, params, timeout):
        self.calls.append(dict(params))
        return self.responses.pop(0)


def test_client_pages_and_retries():
    page = lambda ids, total: FakeResp(200, {"totalResults": total,
                                             "vulnerabilities": [{"cve": {"id": i}} for i in ids]})
    session = FakeSession([FakeResp(403), page(["a", "b"], 3), page(["c"], 3)])
    client = NvdClient(api_key="k", session=session, sleep=lambda s: None)
    end = datetime(2026, 12, 8, tzinfo=timezone.utc)
    ids = [c["id"] for c in client.iter_cves(end - timedelta(days=1), end)]
    assert ids == ["a", "b", "c"]
    assert session.headers["apiKey"] == "k"
    assert [c["startIndex"] for c in session.calls] == [0, 0, 2]
    assert session.calls[0]["lastModStartDate"] == "2026-12-07T00:00:00.000+00:00"


def test_client_splits_long_ranges():
    empty = FakeResp(200, {"totalResults": 0, "vulnerabilities": []})
    session = FakeSession([empty, empty])
    end = datetime(2026, 12, 8, tzinfo=timezone.utc)
    list(NvdClient(session=session, sleep=lambda s: None).iter_cves(end - timedelta(days=200), end))
    assert len(session.calls) == 2


def test_teams_payload():
    out = evaluate([Cve.from_nvd(raw_cve(kev=True))], [Rule(name="kev", kev_only=True)])
    payload = teams.build_payload(out, 1, 2)
    card = payload["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert "(1/2)" in card["body"][0]["text"]
    block = card["body"][1]
    assert "CVE-2026-0001" in block["items"][0]["text"]
    assert block["items"][0]["color"] == "Attention"
    assert {"title": "CISA KEV", "value": "Known exploited"} in block["items"][1]["facts"]


def test_state_roundtrip(tmp_path):
    now = datetime(2026, 12, 8, tzinfo=timezone.utc)
    s = State(tmp_path / "state.json")
    s.last_run = now
    s.mark_alerted(["CVE-1"], now - timedelta(days=400))
    s.mark_alerted(["CVE-2"], now)
    s.prune(now, 365)
    s.save()
    s2 = State(tmp_path / "state.json")
    assert s2.last_run == now and list(s2.alerted) == ["CVE-2"]
