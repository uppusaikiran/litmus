"""litmus CLI: `litmus check …` and `litmus train …`."""

from __future__ import annotations

import argparse
import json
import sys

from litmus import __version__
from litmus.engine import check
from litmus.verdict import Verdict, Weight

_ICON = {"malicious": "✖", "suspicious": "▲", "clean": "✔"}
_MARK = {Weight.HIGH: "!!", Weight.MEDIUM: "! ", Weight.LOW: "~ ", Weight.INFO: "  "}
_LEVEL = {"suspicious": 25, "malicious": 60}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="litmus", description="A litmus test for URLs.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="score one or more URLs (defanged input is fine)")
    c.add_argument("urls", nargs="*", help="URLs to check")
    c.add_argument("-f", "--file", help="read URLs from a file, one per line ('-' for stdin)")
    c.add_argument("-m", "--model", help="blend in a model trained with `litmus train`")
    c.add_argument("--json", action="store_true", help="print JSON")
    c.add_argument("--fail-on", choices=sorted(_LEVEL), help="exit 1 if any URL reaches this")

    t = sub.add_parser("train", help="train the optional model on a labelled CSV")
    t.add_argument("dataset", help="CSV with 'url' and 'label' columns (1/0 or malicious/benign)")
    t.add_argument("-o", "--output", default="litmus-model.npz", help="where to save the model")
    t.add_argument("--test-size", type=float, default=0.2)
    t.add_argument("--force", action="store_true", help="train even if the classes differ in shape")
    return p


def render(v: Verdict) -> str:
    lines = [f"{_ICON[v.label]} {v.label.upper():<10} {v.score:>3}/100  {v.defanged}"]
    if v.model_probability is not None:
        lines.append(f"      model: {v.model_probability:.0%} malicious")
    lines += [f"      {_MARK[s.weight]} {s.reason}" for s in v.signals]
    return "\n".join(lines)


def _urls(args: argparse.Namespace) -> list[str]:
    urls = list(args.urls)
    if args.file == "-":
        lines = sys.stdin.read().splitlines()
    elif args.file:
        with open(args.file, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    else:
        lines = []
    urls += [line.strip() for line in lines if line.strip() and not line.startswith("#")]
    return urls


def _check(args: argparse.Namespace) -> int:
    urls = _urls(args)
    if not urls:
        print("litmus: no URLs given", file=sys.stderr)
        return 2
    model = None
    if args.model:
        from litmus.model import MLUnavailable, Model

        try:
            model = Model.load(args.model)
        except (MLUnavailable, OSError, ValueError) as exc:
            print(f"litmus: {exc}", file=sys.stderr)
            return 2
    verdicts = [check(u, model) for u in urls]
    if args.json:
        payload = [v.to_dict() for v in verdicts]
        print(
            json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, ensure_ascii=False)
        )
    else:
        print("\n".join(render(v) for v in verdicts))
    if args.fail_on and any(v.score >= _LEVEL[args.fail_on] for v in verdicts):
        return 1
    return 0


def _train(args: argparse.Namespace) -> int:
    from litmus.model import MLUnavailable, read_dataset, shape_warnings, train

    try:
        urls, labels = read_dataset(args.dataset)
    except (OSError, ValueError) as exc:
        print(f"litmus: {exc}", file=sys.stderr)
        return 2
    if len(set(labels)) < 2:
        print("litmus: dataset needs both malicious (1) and benign (0) rows", file=sys.stderr)
        return 2
    try:
        warnings = shape_warnings(urls, labels)
        for w in warnings:
            print(f"litmus: warning: {w}", file=sys.stderr)
        if warnings and not args.force:
            print(
                "litmus: refusing to train on a lopsided dataset (use --force to override)",
                file=sys.stderr,
            )
            return 3
        model, metrics = train(urls, labels, test_size=args.test_size)
    except (MLUnavailable, OSError, ValueError) as exc:
        print(f"litmus: {exc}", file=sys.stderr)
        return 2
    model.save(args.output)
    print(json.dumps({"model": args.output, **metrics, "shape_warnings": warnings}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return _check(args) if args.command == "check" else _train(args)
