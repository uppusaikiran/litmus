"""Parse a URL the way an attacker hopes you won't: refang, decode, and split the host."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import tldextract

# Offline: use the public-suffix snapshot bundled with tldextract, never fetch at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_REFANG = [
    (re.compile(r"^hxxp", re.I), "http"),
    (re.compile(r"^fxp", re.I), "ftp"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
]


@dataclass(frozen=True)
class ParsedURL:
    original: str
    url: str
    scheme: str
    userinfo: str
    host: str  # lowercase, IDN decoded to Unicode where possible
    ascii_host: str  # as sent on the wire (punycode)
    port: int | None
    path: str
    query: str
    subdomain: str
    domain: str  # registrable label, e.g. "example" in login.example.co.uk
    suffix: str  # public suffix, e.g. "co.uk"
    ip: str | None  # normalised IP if the host is one (incl. decimal/hex/octal forms)

    @property
    def registrable(self) -> str:
        return f"{self.domain}.{self.suffix}" if self.suffix else self.domain


def refang(text: str) -> str:
    text = text.strip()
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(url: str) -> str:
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")


@lru_cache(maxsize=4096)
def parse(raw: str) -> ParsedURL:
    url = refang(raw)
    if "://" not in url and not re.match(r"^[a-z][a-z0-9+-]*:(?!\d)", url, re.I):
        url = "http://" + url
    parts = urlsplit(url)
    netloc = parts.netloc
    userinfo, _, hostport = netloc.rpartition("@")
    host, port = _split_port(hostport)
    ascii_host = host.lower().rstrip(".")
    try:
        unicode_host = (
            ascii_host.encode("ascii").decode("idna") if "xn--" in ascii_host else ascii_host
        )
    except UnicodeError:
        unicode_host = ascii_host
    ip = _as_ip(ascii_host)
    ext = _EXTRACT(ascii_host) if not ip else None
    return ParsedURL(
        original=raw,
        url=url,
        scheme=parts.scheme.lower(),
        userinfo=unquote(userinfo),
        host=unicode_host,
        ascii_host=ascii_host,
        port=port,
        path=parts.path,
        query=parts.query,
        subdomain=ext.subdomain if ext else "",
        domain=ext.domain if ext else ascii_host,
        suffix=ext.suffix if ext else "",
        ip=ip,
    )


def _split_port(hostport: str) -> tuple[str, int | None]:
    if hostport.startswith("["):  # IPv6 literal
        host, _, rest = hostport[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else None
    host, sep, port = hostport.rpartition(":")
    if sep and port.isdigit():
        return host, int(port)
    return hostport, None


def _as_ip(host: str) -> str | None:
    """Recognise 1.2.3.4, ::1 and the obfuscated forms browsers accept: 3232235777, 0xC0A80001,
    0300.0250.0.1."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        if re.fullmatch(r"0x[0-9a-f]+|\d+", host):
            return str(ipaddress.IPv4Address(_number(host)))
        octets = host.split(".")
        if len(octets) == 4 and all(re.fullmatch(r"0x[0-9a-f]+|\d+", o) for o in octets):
            values = [_number(o) for o in octets]
            if all(0 <= v <= 255 for v in values):
                return ".".join(map(str, values))
    except (ValueError, ipaddress.AddressValueError):
        return None
    return None


def _number(text: str) -> int:
    if text.startswith("0x"):
        return int(text, 16)
    if len(text) > 1 and text.startswith("0"):
        return int(text, 8)
    return int(text)
