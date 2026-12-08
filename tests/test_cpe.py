import pytest

from nvd_monitor import cpe
from nvd_monitor.cpe import CpeMatch, parse, version_key
from nvd_monitor.matching import Cve, Rule, evaluate
from nvd_monitor import teams

APACHE_RANGE = {"vulnerable": True,
                "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50"}


def m(raw):
    return CpeMatch.from_nvd(raw)


def test_parse_pads_and_shorthand():
    assert parse("cpe:2.3:a:Apache:http_server") == ("a", "apache", "http_server") + ("*",) * 8
    assert parse("apache:http_server") == ("*", "apache", "http_server") + ("*",) * 8
    assert parse("apache") == ("*", "apache") + ("*",) * 9


@pytest.mark.parametrize("bad", ["cpe:/a:apache:http_server", "cpe:2.3:x:apache",
                                 "cpe:2.3:a::http_server", "a:b:c",
                                 "cpe:2.3:a:b:c:d:e:f:g:h:i:j:k:l"])
def test_parse_rejects(bad):
    with pytest.raises(ValueError):
        parse(bad)


def test_escaped_colon_stays_in_field():
    assert parse(r"cpe:2.3:a:foo\:bar:baz")[1] == r"foo\:bar"


@pytest.mark.parametrize("pattern,expected", [
    ("cpe:2.3:a:apache:http_server:2.4.49", True),
    ("cpe:2.3:a:apache:http_server:2.4.0", True),     # start including
    ("cpe:2.3:a:apache:http_server:2.4.50", False),   # end excluding
    ("cpe:2.3:a:apache:http_server:2.3.9", False),
    ("cpe:2.3:a:apache:http_server:*", True),
    ("cpe:2.3:a:apache:http_server:2.4.*", True),     # wildcard version overlaps range
    ("cpe:2.3:a:apache:tomcat", False),
    ("cpe:2.3:a:apache:http_*", True),                # wildcard product
    ("cpe:2.3:*:apache:http_server:2.4.49:*:*:*:*:linux", True),  # target_sw * in NVD
])
def test_range_matching(pattern, expected):
    assert m(APACHE_RANGE).matches(parse(pattern)) is expected


def test_all_range_bounds():
    entry = m({"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
               "versionStartExcluding": "7.0", "versionEndIncluding": "7.2.5"})
    ok = lambda v: entry.matches(parse(f"cpe:2.3:o:fortinet:fortios:{v}"))
    assert not ok("7.0") and not ok("7.0.0") and ok("7.0.1") and ok("7.2.5") and not ok("7.2.6")


def test_na_value():
    entry = m({"criteria": "cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"})
    assert entry.matches(parse("cpe:2.3:o:microsoft:windows_10:-"))
    assert not entry.matches(parse("cpe:2.3:o:microsoft:windows_10:1809"))
    assert entry.matches(parse("cpe:2.3:o:microsoft:windows_10:*"))


@pytest.mark.parametrize("lo,hi", [("1.0rc1", "1.0"), ("1.0", "1.0.1"), ("1.9", "1.10"),
                                   ("2.4.9", "2.4.49"), ("10.0.17763", "10.0.19041")])
def test_version_order(lo, hi):
    assert version_key(lo) < version_key(hi)


def test_version_trailing_zero_equal():
    assert version_key("1.0") == version_key("1.0.0") == version_key("1")


def test_describe():
    assert m(APACHE_RANGE).describe() == "apache:http_server 2.4.0 <= v < 2.4.50"
    assert m({"criteria": "cpe:2.3:a:x:y:1.2:*:*:*:*:*:*:*"}).describe() == "x:y 1.2"


def test_rule_reports_matched_cpes_on_card():
    raw = {"id": "CVE-2021-41773", "vulnStatus": "Analyzed", "published": "2021-10-05",
           "descriptions": [{"lang": "en", "value": "Path traversal"}], "metrics": {},
           "configurations": [{"nodes": [{"cpeMatch": [
               APACHE_RANGE,
               {"vulnerable": True, "criteria": "cpe:2.3:o:fedoraproject:fedora:34:*:*:*:*:*:*:*"},
               {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
               {"vulnerable": True, "criteria": "not a cpe"}]}]}]}
    cve = Cve.from_nvd(raw)
    assert len(cve.cpes) == 2  # non-vulnerable and malformed entries dropped
    out = evaluate([cve], [Rule(name="web", cpes=["cpe:2.3:a:apache:http_server:2.4.49"])])
    assert [c.describe() for c in out[0].cpes] == ["apache:http_server 2.4.0 <= v < 2.4.50"]
    facts = teams.build_payload(out)["attachments"][0]["content"]["body"][1]["items"][1]["facts"]
    assert {"title": "Affected (matched CPE)",
            "value": "apache:http_server 2.4.0 <= v < 2.4.50"} in facts


def test_bad_rule_cpe_raises():
    with pytest.raises(ValueError):
        Rule(name="bad", cpes=["cpe:/a:apache"])
