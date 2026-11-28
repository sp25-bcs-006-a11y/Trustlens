"""Measure how well the extension signals separate malicious from benign extensions.

  python evaluation/extensions/evaluate.py features.jsonl [--save-model] [--report report.md]

Reports, on YOUR data:
  1. The current hand-written rule score as a classifier (accuracy, precision, recall).
  2. Which individual signals actually differ between the two groups (lift table).
  3. A logistic-regression model, evaluated with stratified cross-validation (AUC, precision/recall,
     calibration), so every number is on extensions the model did not train on.
--save-model writes data/extension_model.json, which the app then uses for a probability estimate.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import extension_model as em
import extension_signals


def load(path):
    rows, labels, ids = [], [], []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rec = json.loads(line)
                rows.append(rec["features"])
                labels.append(1 if rec["label"] == "malicious" else 0)
                ids.append(rec["id"])
    return rows, labels, ids


def confusion(scores, labels, threshold):
    tp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y)
    fp = sum(1 for s, y in zip(scores, labels) if s >= threshold and not y)
    tn = sum(1 for s, y in zip(scores, labels) if s < threshold and not y)
    fn = sum(1 for s, y in zip(scores, labels) if s < threshold and y)
    return tp, fp, tn, fn


def pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


def summary_line(name, scores, labels, threshold):
    tp, fp, tn, fn = confusion(scores, labels, threshold)
    n = len(labels)
    return (f"{name:34} acc {pct(tp+tn, n):5}%  precision {pct(tp, tp+fp):5}%  recall {pct(tp, tp+fn):5}%  "
            f"(TP {tp} FP {fp} TN {tn} FN {fn})")


def best_threshold_for_precision(scores, labels, target=0.9):
    best = None
    for t in sorted(set(scores)):
        tp, fp, tn, fn = confusion(scores, labels, t)
        if tp + fp and tp / (tp + fp) >= target:
            rec = tp / max(1, tp + fn)
            if best is None or rec > best[1]:
                best = (t, rec)
    return best


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("features_jsonl")
    ap.add_argument("--save-model", action="store_true")
    ap.add_argument("--report")
    args = ap.parse_args(argv)
    rows, labels, ids = load(args.features_jsonl)
    n, pos = len(labels), sum(labels)
    lines = [f"Extensions: {n}  (malicious {pos}, benign {n - pos})"]
    if pos < 5 or n - pos < 5:
        lines.append("WARNING: fewer than 5 of one class. Results below are not meaningful; collect more data.")
    names = extension_signals.feature_names()
    out = {}

    lines.append("\n1. Current rule score as a classifier (threshold: combined score >= 31)")
    rule = [r["rule_score"] + r["code_points"] for r in rows]
    lines.append(summary_line("rule score + code scan", rule, labels, 31))
    out["rule"] = confusion(rule, labels, 31)

    lines.append("\n2. Signals that differ between the groups (share of extensions having the signal)")
    lines.append(f"{'signal':32} {'malicious':>10} {'benign':>8} {'difference':>11}")
    table = []
    for name in names:
        col = [r[name] for r in rows]
        if set(col) <= {0.0, 1.0}:
            m = sum(1 for r, y in zip(rows, labels) if y and r[name]) / max(1, pos)
            b = sum(1 for r, y in zip(rows, labels) if not y and r[name]) / max(1, n - pos)
            table.append((m - b, name, m, b))
    for d, name, m, b in sorted(table, reverse=True)[:12]:
        lines.append(f"{name:32} {m*100:9.0f}% {b*100:7.0f}% {d*100:+10.0f}")
    lines.append("(A signal found equally in both groups tells you nothing, however 'scary' it sounds.)")

    lines.append("\n3. Logistic regression, stratified cross-validation (each score is on unseen extensions)")
    if pos >= 2 and n - pos >= 2:
        scores, folds = em.cross_validate(rows, labels, names)
        lines.append(f"folds: {folds}   AUC: {em.auc(scores, labels):.3f}   (0.5 = coin flip, 1.0 = perfect)")
        lines.append(summary_line("model at probability >= 0.5", scores, labels, 0.5))
        bt = best_threshold_for_precision(scores, labels, 0.9)
        if bt:
            lines.append(summary_line(f"model at >= {bt[0]:.2f} (precision>=90%)", scores, labels, bt[0]))
        else:
            lines.append("No threshold reaches 90% precision on this data.")
        lines.append("\nCalibration (does 'x% likely' mean x%?)")
        lines.append(f"{'predicted':>12} {'count':>6} {'actually malicious':>20}")
        for lo, hi in ((0, .2), (.2, .4), (.4, .6), (.6, .8), (.8, 1.01)):
            idx = [i for i, s in enumerate(scores) if lo <= s < hi]
            if idx:
                lines.append(f"{lo:.1f}-{min(hi,1):.1f}      {len(idx):6} {pct(sum(labels[i] for i in idx), len(idx)):19}%")
        out["auc"] = em.auc(scores, labels)
        model = em.train(rows, labels, names)
        top = sorted(zip(model["weights"], names), reverse=True)
        lines.append("\nStrongest signals pushing towards malicious (model weights):")
        for w, name in top[:8]:
            lines.append(f"  {name:32} {w:+.2f}")
        lines.append("Strongest signals pushing towards benign:")
        for w, name in sorted(zip(model["weights"], names))[:5]:
            lines.append(f"  {name:32} {w:+.2f}")
        if args.save_model:
            em.save(model)
            lines.append(f"\nModel saved to {em.MODEL_PATH}")
    text = "\n".join(lines)
    print(text)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return out


if __name__ == "__main__":
    main()
