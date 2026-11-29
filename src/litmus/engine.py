"""parse → heuristics → (optional model) → verdict."""

from __future__ import annotations

from typing import TYPE_CHECKING

from litmus.parse import defang, parse
from litmus.signals import evaluate
from litmus.verdict import Verdict

if TYPE_CHECKING:
    from litmus.model import Model


def check(url: str, model: Model | None = None) -> Verdict:
    u = parse(url)
    verdict = Verdict(
        url=u.url,
        defanged=defang(u.url),
        host=u.host,
        registrable=u.registrable,
        signals=evaluate(u),
    )
    if model is not None:
        verdict.model_probability = round(model.probability(url), 4)
    return verdict
