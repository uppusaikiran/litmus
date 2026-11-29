"""Signals (why) and the verdict (how worried)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Weight(IntEnum):
    INFO = 0
    LOW = 10
    MEDIUM = 25
    HIGH = 45

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Signal:
    id: str
    weight: Weight
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "weight": str(self.weight), "reason": self.reason}


@dataclass
class Verdict:
    url: str
    defanged: str
    host: str
    registrable: str
    signals: list[Signal] = field(default_factory=list)
    model_probability: float | None = None

    @property
    def score(self) -> int:
        """0-100. Heuristics add up; a model probability, when present, is blended in."""
        heuristic = min(sum(s.weight for s in self.signals), 100)
        if self.model_probability is None:
            return heuristic
        return round(0.5 * heuristic + 50 * self.model_probability)

    @property
    def label(self) -> str:
        if self.score >= 60:
            return "malicious"
        if self.score >= 25:
            return "suspicious"
        return "clean"

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "defanged": self.defanged,
            "host": self.host,
            "registrable_domain": self.registrable,
            "label": self.label,
            "score": self.score,
            "model_probability": self.model_probability,
            "signals": [s.to_dict() for s in self.signals],
        }
