<img src="assets/logo.svg" width="96" height="96" alt="litmus logo: a test strip">

# litmus

**A litmus test for URLs.** Paste a link and get an instant verdict with the reasons
behind it: brand impersonation, typosquats, homograph domains, disguised IPs and other tricks
phishing links rely on. Offline, explainable, and happy with defanged input.

```console
$ litmus check "hxxp://paypal.com-account-verify[.]tk/login/verify" https://rnicrosoft.com/ \
               http://xn--pypal-4ve.com/signin https://github.com/login
✖ MALICIOUS   80/100  hxxp://paypal[.]com-account-verify[.]tk/login/verify
      !! 'paypal' appears in the subdomain/path of com-account-verify.tk
      !  asks for sign-in/verification (login, verify) over plain HTTP
      ~  .tk is cheap and heavily abused
▲ SUSPICIOUS  45/100  hxxps://rnicrosoft[.]com/
      !! rnicrosoft is 'microsoft' with look-alike characters
✖ MALICIOUS   70/100  hxxp://xn--pypal-4ve[.]com/signin
      !! mixes Cyrillic + Latin letters: pаypal.com looks like Latin
      !  asks for sign-in/verification (signin) over plain HTTP
✔ CLEAN        0/100  hxxps://github[.]com/login
```

litmus never visits the URL. It reasons about the string alone, so it is safe on live
malicious links and fast enough for millions of them.

## What it catches

| Signal | Example | Weight |
|---|---|---|
| Brand in someone else's domain | `paypal-account-verify.tk` | high |
| Brand in subdomain or path | `paypal.com-account-verify.tk`, `site.net/paypal/login` | high |
| Typosquat (homoglyphs + one edit) | `paypa1.com`, `rnicrosoft.com`, `netfllx.com` | high |
| Homograph (mixed scripts) | `xn--pypal-4ve.com` → `pаypal.com` with a Cyrillic `а` | high |
| `user@host` trick | `http://paypal.com@203.0.113.9/` | high |
| IP in disguise | `http://3405803785/`, `0xCB007109`, `0313.0.0161.011` | high |
| Code-running schemes | `javascript:`, `data:`, `vbscript:`, `file:` | high |
| Credential lure | `/login/verify`, sign-in words over plain HTTP | medium |
| Executable download | `invoice.pdf.exe`, `.apk`, `.hta`, `.iso` | medium |
| Open redirect | `?url=https://…`, `?next=//…` | medium |
| Machine-generated domain | `qxzv7kp2mwr9tj4h.com` | medium |
| Raw IP host · shortener · abused TLD · deep subdomains · many hyphens · odd port · heavy encoding | | low |

The score adds the weights (capped at 100): **60+ malicious, 25+ suspicious**. Domains are split
with the Public Suffix List, so `login.example.co.uk` is understood as `example.co.uk`.

## Install

```bash
pip install "litmus-url @ git+https://github.com/uppusaikiran/litmus"        # heuristics
pip install "litmus-url[ml] @ git+https://github.com/uppusaikiran/litmus"    # + model training
```

## Use

```bash
litmus check https://example.com/login                 # one or more URLs
litmus check -f urls.txt                               # one per line (# comments ok), '-' = stdin
litmus check "hxxps://evil[.]example/x" --json         # defanged in, JSON out
cat proxy.log | cut -d' ' -f7 | litmus check -f - --fail-on malicious   # gate a pipeline
```

```python
from litmus import check

verdict = check("https://paypa1.com/login")
print(verdict.label, verdict.score)  # suspicious 45
for signal in verdict.signals:  # strongest first
    print(signal.weight, signal.reason)
```

## Optional: train your own model

Heuristics explain; a model generalises. Train one on any labelled CSV (`url,label` with
`1/0` or `malicious/benign`), for example URLhaus or PhishTank for bad links and a top-sites
list for good ones:

```bash
litmus train data.csv -o model.npz     # prints precision / recall / F1 / ROC AUC on a held-out split
litmus check -m model.npz https://example.com/
```

The model is logistic regression over character 3–5-grams plus the engineered features and
signals above. Its score is blended 50/50 with the heuristics. **Models are saved as plain
`.npz` arrays and loaded with `allow_pickle=False`**, so a model file from someone else
cannot run code on your machine. No dataset is bundled; bring your own.

**`litmus train` checks your dataset before trusting it.** If the two classes differ in
*shape* (for example benign rows that are bare domains while malicious rows are full URLs
with paths) a model can score ~100% in testing by learning that shortcut, then flag
`github.com/login` as malicious in real use. litmus measures paths, HTTPS, query strings and
subdomains per class and refuses to train when they are lopsided (`--force` overrides):

```console
$ litmus train urls-2018.csv
litmus: warning: 0% of benign vs 100% of malicious URLs have a path: the model can learn
        the dataset's shape instead of real signals
litmus: refusing to train on a lopsided dataset (use --force to override)
```

That is exactly what happened with the dataset version 1 shipped, which is why no pretrained
model is included. For benign data, use full URLs (with paths) from real browsing or crawl
data rather than a top-domains list.

## How it works

```
src/litmus/
├── parse.py      refang, IDN decode, IP de-obfuscation, Public Suffix split
├── signals.py    one small rule per trick, each returns an explainable Signal
├── knowledge.py  brands, abused TLDs, shorteners, lure words (extend for your environment)
├── features.py   numeric features for the model
├── model.py      train / save / load (pickle-free)
├── engine.py     parse → signals → (model) → verdict
└── cli.py        `litmus check` and `litmus train`
```

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

The tests cover every signal, a set of legitimate URLs that must stay clean (false-positive
guard), and a full train → save → load round trip on synthetic data.

## History

Version 1 (2018) was `Malicious-URL-Detector`, a notebook-style scikit-learn experiment with
a committed dataset and pickled model. Version 2 is a rewrite: explainable heuristics first,
a safe optional model second, tests and CI throughout.

## License

MIT
