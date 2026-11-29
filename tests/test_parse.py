import pytest

from litmus.parse import defang, parse, refang


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("hxxp://evil[.]example[.]com/x", "http://evil.example.com/x"),
        ("hxxps://bad(.)site", "https://bad.site"),
        ("example[dot]com", "example.com"),
    ],
)
def test_refang(raw, clean):
    assert refang(raw) == clean


def test_defang_roundtrip():
    assert defang("http://evil.example.com") == "hxxp://evil[.]example[.]com"
    assert parse(defang("http://evil.example.com/a")).url == "http://evil.example.com/a"


def test_registrable_domain_uses_public_suffix_list():
    u = parse("https://login.secure.example.co.uk/path?q=1")
    assert (u.subdomain, u.domain, u.suffix) == ("login.secure", "example", "co.uk")
    assert u.registrable == "example.co.uk"


def test_userinfo_and_port():
    u = parse("http://paypal.com@203.0.113.9:8081/login")
    assert u.userinfo == "paypal.com" and u.ip == "203.0.113.9" and u.port == 8081


@pytest.mark.parametrize("host", ["3405803785", "0xCB007109", "0313.0.0161.011"])
def test_obfuscated_ip_forms(host):
    assert parse(f"http://{host}/").ip == "203.0.113.9"


def test_punycode_is_decoded():
    assert parse("http://xn--pypal-4ve.com").host == "pаypal.com"  # Cyrillic а


def test_bare_domain_gets_a_scheme():
    assert parse("example.com/a").scheme == "http"


def test_host_with_port_is_not_mistaken_for_a_scheme():
    u = parse("example.com:8080/x")
    assert (u.scheme, u.ascii_host, u.port) == ("http", "example.com", 8080)
