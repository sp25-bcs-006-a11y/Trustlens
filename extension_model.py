"""A small, explainable model over the extension feature vector (pure Python, no dependencies).

Logistic regression with L2 regularisation on standardised features. It is deliberately simple:
you can read every weight, and it gives a probability that is checked against held-out data.
"""
import json
import math
import os
import random

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "extension_model.json")


def _sigmoid(z):
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-min(z, 50)))
    e = math.exp(max(z, -50))
    return e / (1.0 + e)


def standardise(rows, names):
    means, stds = [], []
    for j, n in enumerate(names):
        col = [r[n] for r in rows]
        m = sum(col) / len(col)
        sd = math.sqrt(sum((x - m) ** 2 for x in col) / len(col)) or 1.0
        means.append(m)
        stds.append(sd)
    return means, stds


def _matrix(rows, names, means, stds):
    return [[(r.get(n, 0.0) - means[j]) / stds[j] for j, n in enumerate(names)] for r in rows]


def train(rows, labels, names, l2=1.0, iterations=600, lr=0.1, seed=1):
    """rows: list of feature dicts; labels: 1 = malicious, 0 = benign. Returns a model dict."""
    means, stds = standardise(rows, names)
    X = _matrix(rows, names, means, stds)
    n, d = len(X), len(names)
    pos = sum(labels)
    # balance the classes so a small malicious set is not drowned out
    w_pos = n / (2.0 * max(1, pos))
    w_neg = n / (2.0 * max(1, n - pos))
    w = [0.0] * d
    b = 0.0
    for _ in range(iterations):
        gw = [0.0] * d
        gb = 0.0
        for xi, yi in zip(X, labels):
            p = _sigmoid(sum(wj * xj for wj, xj in zip(w, xi)) + b)
            weight = w_pos if yi else w_neg
            err = (p - yi) * weight
            for j in range(d):
                gw[j] += err * xi[j]
            gb += err
        for j in range(d):
            w[j] -= lr * (gw[j] / n + l2 * w[j] / n)
        b -= lr * gb / n
    return {"names": list(names), "means": means, "stds": stds, "weights": w, "bias": b, "n_train": n, "n_malicious": pos}


def predict(model, features):
    z = model["bias"]
    for j, name in enumerate(model["names"]):
        z += model["weights"][j] * ((features.get(name, 0.0) - model["means"][j]) / model["stds"][j])
    return _sigmoid(z)


def explain(model, features, top=5):
    """Features pushing this extension's probability up the most."""
    parts = []
    for j, name in enumerate(model["names"]):
        contrib = model["weights"][j] * ((features.get(name, 0.0) - model["means"][j]) / model["stds"][j])
        parts.append((contrib, name))
    parts.sort(reverse=True)
    return [(n, round(c, 2)) for c, n in parts[:top] if c > 0.05]


def auc(scores, labels):
    pairs = sorted(zip(scores, labels))
    pos = sum(labels)
    neg = len(labels) - pos
    if not pos or not neg:
        return float("nan")
    rank_sum = 0.0
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        rank_sum += avg_rank * sum(1 for k in range(i, j) if pairs[k][1])
        i = j
    return (rank_sum - pos * (pos + 1) / 2.0) / (pos * neg)


def cross_validate(rows, labels, names, folds=5, seed=1, **kw):
    """Stratified k-fold. Returns out-of-fold probabilities in the original order."""
    rnd = random.Random(seed)
    idx_pos = [i for i, y in enumerate(labels) if y]
    idx_neg = [i for i, y in enumerate(labels) if not y]
    rnd.shuffle(idx_pos)
    rnd.shuffle(idx_neg)
    folds = max(2, min(folds, len(idx_pos), len(idx_neg)))
    assign = {}
    for k, i in enumerate(idx_pos):
        assign[i] = k % folds
    for k, i in enumerate(idx_neg):
        assign[i] = k % folds
    out = [0.0] * len(rows)
    for f in range(folds):
        train_idx = [i for i in range(len(rows)) if assign[i] != f]
        test_idx = [i for i in range(len(rows)) if assign[i] == f]
        model = train([rows[i] for i in train_idx], [labels[i] for i in train_idx], names, **kw)
        for i in test_idx:
            out[i] = predict(model, rows[i])
    return out, folds


def save(model, path=MODEL_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(model, fh, indent=1)


def load(path=MODEL_PATH):
    try:
        with open(path, encoding="utf-8") as fh:
            model = json.load(fh)
        if not all(k in model for k in ("names", "means", "stds", "weights", "bias")):
            return None
        return model
    except (OSError, ValueError):
        return None
