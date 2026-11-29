"""Explainable heuristics. Each rule looks at a parsed URL and may emit one Signal."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Iterator
from urllib.parse import parse_qsl, unquote

from litmus.knowledge import (
    BRANDS,
    CREDENTIAL_WORDS,
    HOMOGLYPHS,
    REDIRECT_PARAMS,
    RISKY_DOWNLOADS,
    RISKY_TLDS,
    SHORTENERS,
)
from litmus.parse import ParsedURL
from litmus.verdict import Signal, Weight

Rule = Callable[[ParsedURL], Iterator[Signal]]
RULES: list[Rule] = []
_LEGIT = {d for domains in BRANDS.values() for d in domains}


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


def evaluate(u: ParsedURL) -> list[Signal]:
    signals = [s for r in RULES for s in r(u)]
    return sorted(signals, key=lambda s: s.weight, reverse=True)


def _is_legit(u: ParsedURL) -> bool:
    return u.registrable in _LEGIT


@rule
def dangerous_scheme(u: ParsedURL) -> Iterator[Signal]:
    if u.scheme in {"javascript", "data", "vbscript", "file"}:
        yield Signal("scheme", Weight.HIGH, f"'{u.scheme}:' URLs run code or read local files")


@rule
def ip_host(u: ParsedURL) -> Iterator[Signal]:
    if not u.ip:
        return
    if u.ascii_host != u.ip:
        yield Signal(
            "ip-obfuscated",
            Weight.HIGH,
            f"host is an IP written in disguise ({u.ascii_host} = {u.ip})",
        )
    else:
        yield Signal("ip-host", Weight.MEDIUM, f"host is a raw IP address ({u.ip})")


@rule
def userinfo_trick(u: ParsedURL) -> Iterator[Signal]:
    if u.userinfo:
        yield Signal(
            "userinfo",
            Weight.HIGH,
            f"text before '@' is ignored by browsers: real host is {u.ascii_host}",
        )


@rule
def punycode(u: ParsedURL) -> Iterator[Signal]:
    if "xn--" not in u.ascii_host:
        return
    scripts = {_script(ch) for ch in u.host if ch.isalpha()}
    if len(scripts) > 1:
        yield Signal(
            "homograph",
            Weight.HIGH,
            f"mixes {' + '.join(sorted(scripts))} letters: {u.host} looks like Latin",
        )
    else:
        yield Signal("punycode", Weight.LOW, f"internationalised domain ({u.host})")


@rule
def brand_impersonation(u: ParsedURL) -> Iterator[Signal]:
    if _is_legit(u) or u.ip:
        return
    elsewhere = f"{u.subdomain}.{u.path}".lower()
    domain = u.domain.lower()
    tokens = set(re.split(r"[^a-z]+", domain))
    for brand in BRANDS:
        # short brands must be a whole token ("chase" must not fire on "purchase")
        if brand in tokens or (len(brand) >= 6 and brand in domain):
            yield Signal(
                "brand-in-domain",
                Weight.HIGH,
                f"'{brand}' in {u.registrable}, which {brand} does not own",
            )
            return
        if re.search(rf"(^|[^a-z]){brand}([^a-z]|$)", elsewhere):
            yield Signal(
                "brand-elsewhere",
                Weight.HIGH,
                f"'{brand}' appears in the subdomain/path of {u.registrable}",
            )
            return


@rule
def typosquat(u: ParsedURL) -> Iterator[Signal]:
    if _is_legit(u) or u.ip or len(u.domain) < 4:
        return
    label = u.domain.lower().translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand in BRANDS:
        if label == brand and u.domain.lower() != brand:
            yield Signal(
                "typosquat", Weight.HIGH, f"{u.domain} is '{brand}' with look-alike characters"
            )
            return
        # one edit only for longer brands: "steam" vs "stream" is a real word, not a squat
        if label != brand and len(brand) >= 6 and _distance(label, brand) == 1:
            yield Signal("typosquat", Weight.HIGH, f"{u.domain} is one edit away from '{brand}'")
            return


@rule
def risky_tld(u: ParsedURL) -> Iterator[Signal]:
    tld = u.suffix.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        yield Signal("risky-tld", Weight.LOW, f".{tld} is cheap and heavily abused")


@rule
def shortener(u: ParsedURL) -> Iterator[Signal]:
    if u.registrable in SHORTENERS or u.ascii_host in SHORTENERS:
        yield Signal("shortener", Weight.LOW, "URL shortener hides the real destination")


@rule
def credential_lure(u: ParsedURL) -> Iterator[Signal]:
    if _is_legit(u):
        return
    text = f"{u.subdomain} {u.path} {u.query}".lower()
    words = [w for w in CREDENTIAL_WORDS if w in text]
    if len(words) >= 2 or (words and u.scheme == "http"):
        yield Signal(
            "credential-lure",
            Weight.MEDIUM,
            f"asks for sign-in/verification ({', '.join(words[:4])})"
            + (" over plain HTTP" if u.scheme == "http" else ""),
        )


@rule
def risky_download(u: ParsedURL) -> Iterator[Signal]:
    path = unquote(u.path).lower()
    if path.endswith(RISKY_DOWNLOADS):
        yield Signal(
            "download",
            Weight.MEDIUM,
            f"links straight to an executable or script ({path.rsplit('/', 1)[-1]})",
        )


@rule
def open_redirect(u: ParsedURL) -> Iterator[Signal]:
    for key, value in parse_qsl(u.query, keep_blank_values=True):
        if key.lower() in REDIRECT_PARAMS and re.match(r"(https?:)?//", unquote(value), re.I):
            yield Signal("redirect", Weight.MEDIUM, f"forwards to another site via '{key}='")
            return


@rule
def dga_like(u: ParsedURL) -> Iterator[Signal]:
    label = u.domain.lower()
    if u.ip or len(label) < 12 or not label.isalnum():
        return
    vowels = sum(ch in "aeiou" for ch in label) / len(label)
    if _entropy(label) > 3.6 and (vowels < 0.25 or any(ch.isdigit() for ch in label)):
        yield Signal("dga", Weight.MEDIUM, f"{label} looks machine-generated (high entropy)")


@rule
def structure(u: ParsedURL) -> Iterator[Signal]:
    depth = u.subdomain.count(".") + 1 if u.subdomain else 0
    if depth >= 4:
        yield Signal("deep-subdomain", Weight.LOW, f"{depth} levels of subdomain")
    if u.domain.count("-") >= 3 and not u.domain.startswith("xn--"):  # punycode uses hyphens
        yield Signal("hyphens", Weight.LOW, f"{u.domain.count('-')} hyphens in the domain")
    if len(u.url) > 150:
        yield Signal("long", Weight.LOW, f"unusually long URL ({len(u.url)} characters)")
    if u.port and u.port not in {80, 443, 8080, 8443}:
        yield Signal("port", Weight.LOW, f"non-standard port {u.port}")
    if u.url.count("%") > 10 or re.search(r"%25[0-9a-f]{2}", u.url, re.I):
        yield Signal("encoding", Weight.LOW, "heavy or double percent-encoding")


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _entropy(text: str) -> float:
    counts = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())


def _script(ch: str) -> str:
    code = ord(ch)
    if code < 0x250:
        return "Latin"
    if 0x370 <= code < 0x400:
        return "Greek"
    if 0x400 <= code < 0x530:
        return "Cyrillic"
    return "other"
