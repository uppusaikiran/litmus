import pytest

from litmus import check


def ids(url):
    return {s.id for s in check(url).signals}


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://paypal.com@203.0.113.9/login", {"userinfo", "ip-host"}),
        ("http://3405803785/payload", {"ip-obfuscated"}),
        ("http://xn--pypal-4ve.com/signin", {"homograph"}),
        ("https://paypal-account-verify.tk/", {"brand-in-domain", "risky-tld"}),
        ("https://paypal-account-verify.example.tk/", {"brand-elsewhere"}),
        ("https://secure.example.net/paypal/login/verify", {"brand-elsewhere", "credential-lure"}),
        ("https://paypa1.com/", {"typosquat"}),
        ("https://rnicrosoft.com/", {"typosquat"}),
        ("https://netfllx.com/", {"typosquat"}),
        ("https://bit.ly/3abcde", {"shortener"}),
        ("http://files.example.net/invoice.pdf.exe", {"download"}),
        ("https://example.org/out?url=https%3A%2F%2Fevil.example", {"redirect"}),
        ("http://qxzv7kp2mwr9tj4h.com/", {"dga"}),
        ("javascript:alert(1)", {"scheme"}),
        ("http://example.com:31337/", {"port"}),
    ],
)
def test_signal_fires(url, expected):
    assert expected <= ids(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com/signin",
        "https://accounts.google.com/ServiceLogin",
        "https://github.com/login",
        "https://www.purchase.example.com/",  # contains "chase", must not fire
        "https://stream.example.com/",  # one edit from "steam", must not fire
        "https://en.wikipedia.org/wiki/Phishing",
        "https://stackoverflow.com/questions/1",
    ],
)
def test_legitimate_urls_stay_clean(url):
    assert check(url).label == "clean", check(url).to_dict()


def test_obvious_phish_is_malicious():
    v = check("hxxp://paypal.com-account-verify[.]tk/login/verify")
    assert v.label == "malicious"
    assert v.signals[0].weight >= v.signals[-1].weight  # strongest reason first
