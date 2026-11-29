"""litmus: a litmus test for URLs."""

from litmus.engine import check
from litmus.verdict import Signal, Verdict

__all__ = ["Signal", "Verdict", "check"]
__version__ = "2.0.0"
