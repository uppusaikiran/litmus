"""Optional ML layer: character n-grams + engineered features → logistic regression.

Models are saved as plain arrays in a .npz file (no pickle), so loading a model someone sent
you cannot execute code.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from litmus.features import NAMES, vector
from litmus.parse import parse

N_HASH = 2**18
FORMAT = "litmus-model-v1"


class MLUnavailable(RuntimeError):
    pass


def _deps() -> tuple[Any, Any, Any]:
    try:
        import numpy as np
        from scipy import sparse
        from sklearn.feature_extraction.text import HashingVectorizer
    except ImportError as exc:
        raise MLUnavailable("install with: pip install 'litmus-url[ml]'") from exc
    return np, sparse, HashingVectorizer


def _matrix(urls: list[str], mean: Any, std: Any) -> Any:
    np, sparse, hashing_vectorizer = _deps()
    hasher = hashing_vectorizer(
        analyzer="char_wb", ngram_range=(3, 5), n_features=N_HASH, alternate_sign=False, norm="l2"
    )
    grams = hasher.transform([parse(u).url.lower() for u in urls])
    dense = (np.array([vector(parse(u)) for u in urls], dtype=float) - mean) / std
    return sparse.hstack([grams, sparse.csr_matrix(dense)]).tocsr()


@dataclass
class Model:
    coef: Any
    intercept: float
    mean: Any
    std: Any

    def probability(self, url: str) -> float:
        np, _, _ = _deps()
        x = _matrix([url], self.mean, self.std)
        z = float((x @ self.coef)[0] + self.intercept)
        return float(1 / (1 + np.exp(-z)))

    def save(self, path: str | Path) -> None:
        np, _, _ = _deps()
        np.savez_compressed(
            path,
            format=np.array(FORMAT),
            coef=self.coef,
            intercept=np.array(self.intercept),
            mean=self.mean,
            std=self.std,
        )

    @classmethod
    def load(cls, path: str | Path) -> Model:
        np, _, _ = _deps()
        with np.load(path, allow_pickle=False) as data:
            if str(data["format"]) != FORMAT:
                raise ValueError(f"{path} is not a {FORMAT} file")
            return cls(data["coef"], float(data["intercept"]), data["mean"], data["std"])


def read_dataset(path: str | Path) -> tuple[list[str], list[int]]:
    """CSV with a URL column and a 0/1 (or benign/malicious) label column; header required."""
    urls, labels = [], []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        fields = {f.lower(): f for f in reader.fieldnames or []}
        url_col = fields.get("url")
        label_col = fields.get("label") or fields.get("lable") or fields.get("class")
        if not url_col or not label_col:
            raise ValueError("dataset needs 'url' and 'label' columns")
        for row in reader:
            raw = (row[label_col] or "").strip().lower()
            if raw in {"1", "malicious", "bad", "phishing"}:
                labels.append(1)
            elif raw in {"0", "benign", "good", "legit"}:
                labels.append(0)
            else:
                continue
            urls.append(row[url_col])
    return urls, labels


SHAPE_GAP = 0.6  # a trait present in one class and absent in the other lets a model cheat


def shape_warnings(urls: list[str], labels: list[int]) -> list[str]:
    """Spot datasets where the classes differ in *shape* rather than in maliciousness, e.g.
    benign rows that are bare domains while malicious rows are full URLs. A model trained on
    such data scores perfectly in testing and fails on real traffic."""
    traits = {
        "a path": lambda p: len(p.path) > 1,
        "HTTPS": lambda p: p.scheme == "https",
        "a query string": lambda p: bool(p.query),
        "a subdomain": lambda p: bool(p.subdomain) and p.subdomain != "www",
    }
    rates: dict[int, dict[str, float]] = {}
    for label in (0, 1):
        rows = [parse(u) for u, y in zip(urls, labels, strict=True) if y == label]
        rates[label] = {t: sum(map(f, rows)) / max(len(rows), 1) for t, f in traits.items()}
    warnings = []
    for trait in traits:
        good, bad = rates[0][trait], rates[1][trait]
        if abs(good - bad) >= SHAPE_GAP:
            warnings.append(
                f"{good:.0%} of benign vs {bad:.0%} of malicious URLs have {trait}: the model can "
                f"learn the dataset's shape instead of real signals"
            )
    return warnings


def train(
    urls: list[str], labels: list[int], test_size: float = 0.2, seed: int = 7
) -> tuple[Model, dict[str, float]]:
    np, _, _ = _deps()
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
    from sklearn.model_selection import train_test_split

    tr_u, te_u, tr_y, te_y = train_test_split(
        urls, labels, test_size=test_size, random_state=seed, stratify=labels
    )
    feats = np.array([vector(parse(u)) for u in tr_u], dtype=float)
    mean, std = feats.mean(axis=0), feats.std(axis=0) + 1e-9
    clf = LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")
    clf.fit(_matrix(tr_u, mean, std), tr_y)
    model = Model(clf.coef_.ravel(), float(clf.intercept_[0]), mean, std)

    scores = clf.predict_proba(_matrix(te_u, mean, std))[:, 1]
    predicted = (scores >= 0.5).astype(int)
    metrics = {
        "train": len(tr_u),
        "test": len(te_u),
        "precision": round(precision_score(te_y, predicted, zero_division=0), 3),
        "recall": round(recall_score(te_y, predicted, zero_division=0), 3),
        "f1": round(f1_score(te_y, predicted, zero_division=0), 3),
        "roc_auc": round(roc_auc_score(te_y, scores), 3) if len(set(te_y)) > 1 else float("nan"),
        "features": len(NAMES) + N_HASH,
    }
    return model, metrics
