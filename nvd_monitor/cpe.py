"""CPE 2.3 formatted-string parsing and matching against NVD configuration data.

A CPE 2.3 name has 11 fields after the ``cpe:2.3:`` prefix:
part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
``*`` means ANY, ``-`` means NOT APPLICABLE, and ``*`` / ``?`` inside a value are wildcards.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language",
          "sw_edition", "target_sw", "target_hw", "other")
VERSION = FIELDS.index("version")
_SPLIT = re.compile(r"(?<!\\):")

Cpe = tuple[str, ...]


def parse(value: str, shorthand: bool = True) -> Cpe:
    """Parse a CPE 2.3 string into its 11 fields; missing trailing fields become ``*``.

    With ``shorthand``, ``vendor`` and ``vendor:product`` are also accepted.
    """
    text = value.strip().lower()
    if text.startswith("cpe:2.3:"):
        parts = _SPLIT.split(text)[2:]
    elif text.startswith("cpe:") or not shorthand:
        raise ValueError(f"not a CPE 2.3 name: {value!r}")
    else:
        parts = _SPLIT.split(text)
        if len(parts) > 2:
            raise ValueError(f"use 'vendor', 'vendor:product' or a full 'cpe:2.3:...' name: {value!r}")
        parts = ["*", *parts]
    if not parts or len(parts) > len(FIELDS) or any(p == "" for p in parts):
        raise ValueError(f"invalid CPE 2.3 name: {value!r}")
    if parts[0] not in ("a", "o", "h", "*"):
        raise ValueError(f"CPE part must be a, o, h or *: {value!r}")
    return tuple(parts) + ("*",) * (len(FIELDS) - len(parts))


def _has_wildcard(value: str) -> bool:
    return re.search(r"(?<!\\)[*?]", value) is not None


def _wildcard_regex(value: str) -> re.Pattern:
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            out.append(re.escape(value[i:i + 2]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("".join(out))


def _value_matches(pattern: str, target: str) -> bool:
    if pattern == "*" or target == "*":
        return True
    if pattern == "-" or target == "-":
        return pattern == target
    if _has_wildcard(pattern):
        return _wildcard_regex(pattern).fullmatch(target) is not None
    return pattern == target


def version_key(version: str):
    """Best-effort ordering key: 1.0rc1 < 1.0 == 1.0.0 < 1.0.1 < 1.10."""
    tokens = [(2, int(t)) if t.isdigit() else (0, t)
              for t in re.findall(r"\d+|[a-z]+", version.lower())] + [(1,)]
    # Zeros just before the end or a pre-release tag don't count: 1.0 == 1, 1.0rc1 == 1rc1.
    out = []
    for tok in reversed(tokens):
        if tok == (2, 0) and (not out or out[-1][0] != 2):
            continue
        out.append(tok)
    return tuple(reversed(out))


@dataclass(frozen=True)
class CpeMatch:
    """One vulnerable ``cpeMatch`` entry from an NVD CVE, including any version range."""
    criteria: str
    fields: Cpe
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None

    @classmethod
    def from_nvd(cls, raw: dict) -> "CpeMatch":
        return cls(
            criteria=raw["criteria"],
            fields=parse(raw["criteria"], shorthand=False),
            start_including=raw.get("versionStartIncluding"),
            start_excluding=raw.get("versionStartExcluding"),
            end_including=raw.get("versionEndIncluding"),
            end_excluding=raw.get("versionEndExcluding"),
        )

    @property
    def has_range(self) -> bool:
        return any((self.start_including, self.start_excluding,
                    self.end_including, self.end_excluding))

    def matches(self, pattern: Cpe) -> bool:
        for i, (p, c) in enumerate(zip(pattern, self.fields)):
            ok = self._version_matches(p, c) if i == VERSION else _value_matches(p, c)
            if not ok:
                return False
        return True

    def _version_matches(self, p: str, c: str) -> bool:
        if not _value_matches(p, c):
            return False
        if p == "*" or p == "-" or not self.has_range or _has_wildcard(p):
            return True  # a wildcard version is treated as overlapping any range
        v = version_key(p)
        if self.start_including and v < version_key(self.start_including):
            return False
        if self.start_excluding and v <= version_key(self.start_excluding):
            return False
        if self.end_including and v > version_key(self.end_including):
            return False
        if self.end_excluding and v >= version_key(self.end_excluding):
            return False
        return True

    def describe(self) -> str:
        """Short form for alerts, e.g. ``apache:http_server 2.4.0 <= v < 2.4.50``."""
        f = self.fields
        name = f"{f[1]}:{f[2]}"
        update = "" if f[4] in ("*", "-") else f" {f[4]}"
        if self.has_range:
            lo = (f"{self.start_including} <= " if self.start_including
                  else f"{self.start_excluding} < " if self.start_excluding else "")
            hi = (f" <= {self.end_including}" if self.end_including
                  else f" < {self.end_excluding}" if self.end_excluding else "")
            return f"{name} {lo}v{hi}"
        return name if f[VERSION] in ("*", "-") else f"{name} {f[VERSION]}{update}"
