"""Curated reference lists. Heuristics, not ground truth: extend them for your environment."""

# Frequently impersonated brands → domains they legitimately use.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "office365": ("office.com", "microsoft.com"),
    "outlook": ("outlook.com", "live.com", "office.com"),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "gmail": ("gmail.com", "google.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "github": ("github.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "irs": ("irs.gov",),
    "wetransfer": ("wetransfer.com",),
}

# TLDs that are cheap, rarely used by established businesses, and heavily abused.
RISKY_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "top",
        "xyz",
        "buzz",
        "rest",
        "zip",
        "mov",
        "click",
        "country",
        "kim",
        "science",
        "work",
        "gdn",
        "loan",
        "men",
        "date",
        "racing",
        "review",
        "stream",
        "win",
    }
)

SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "t.ly",
        "s.id",
        "tiny.cc",
    }
)

CREDENTIAL_WORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "wallet",
    "unlock",
    "suspend",
    "confirm",
    "billing",
    "auth",
)

RISKY_DOWNLOADS = (
    ".exe",
    ".scr",
    ".msi",
    ".apk",
    ".js",
    ".jse",
    ".vbs",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".jar",
    ".iso",
    ".img",
    ".lnk",
    ".dll",
)

REDIRECT_PARAMS = (
    "url",
    "redirect",
    "redirect_uri",
    "next",
    "return",
    "returnurl",
    "goto",
    "dest",
    "destination",
    "continue",
    "target",
)

# Characters attackers swap in to fake a brand name.
HOMOGLYPHS = str.maketrans(
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l"}
)
