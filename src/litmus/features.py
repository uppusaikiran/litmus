"""Numeric features for the optional ML model (heuristic signals are features too)."""

from __future__ import annotations

from litmus.parse import ParsedURL
from litmus.signals import RULES, _entropy

SIGNAL_IDS = (
    "scheme",
    "ip-obfuscated",
    "ip-host",
    "userinfo",
    "homograph",
    "punycode",
    "brand-in-domain",
    "brand-elsewhere",
    "typosquat",
    "risky-tld",
    "shortener",
    "credential-lure",
    "download",
    "redirect",
    "dga",
    "deep-subdomain",
    "hyphens",
    "long",
    "port",
    "encoding",
)

NAMES = (
    "len_url",
    "len_host",
    "len_path",
    "dots",
    "hyphens",
    "digits_ratio",
    "subdomain_depth",
    "query_params",
    "host_entropy",
    "is_https",
) + tuple(f"signal:{s}" for s in SIGNAL_IDS)


def vector(u: ParsedURL) -> list[float]:
    fired = {s.id for r in RULES for s in r(u)}
    host = u.ascii_host or "x"
    lexical = [
        len(u.url),
        len(host),
        len(u.path),
        u.url.count("."),
        u.url.count("-"),
        sum(ch.isdigit() for ch in u.url) / max(len(u.url), 1),
        u.subdomain.count(".") + 1 if u.subdomain else 0,
        u.query.count("&") + 1 if u.query else 0,
        _entropy(host),
        1.0 if u.scheme == "https" else 0.0,
    ]
    return lexical + [1.0 if s in fired else 0.0 for s in SIGNAL_IDS]
