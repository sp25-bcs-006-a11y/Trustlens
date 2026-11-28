"""Measure the website checker on a labelled sample set (offline, no network).

Run:  python evaluation/evaluate.py
Samples are hand-written examples in the style of real phishing and legitimate
sites; they are NOT a real-world benchmark. Numbers show how the rules behave on
these cases and should be reported that way. A site is "flagged" at risk >= THRESHOLD.
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import content_analyzer as ca
import website_review as wr
from website_analyzer import analyze_website

THRESHOLD = 31
URL_ONLY = "--url-only" in sys.argv or "--csv" in sys.argv
HERE = os.path.dirname(os.path.abspath(__file__))


def run(sample):
    result = analyze_website(sample["url"], allow_external=False)
    html = None if URL_ONLY else sample.get("html")
    if html is not None:
        fetch = lambda u, *a: {"status": "ok", "http_status": 200, "content_type": "text/html",
                               "body": html.encode(), "final_url": u}
        crawl = ca.analyze_site(result["url"], fetch=fetch)
    else:
        crawl = {"status": "disabled", "pages": [], "findings": [], "positives": [], "points": 0}
    wr.merge_crawl(result, crawl)
    return result["score"]


def load_samples():
    if "--csv" in sys.argv:
        import csv
        path = sys.argv[sys.argv.index("--csv") + 1]
        with open(path, newline="", encoding="utf-8") as fh:
            rows = [{"url": r["url"].strip(), "label": r["label"].strip().lower(), "html": None}
                    for r in csv.DictReader(fh) if r.get("url") and r.get("label", "").strip().lower() in {"malicious", "legitimate"}]
        sys.argv.append("--url-only")
        return rows
    return json.load(open(os.path.join(HERE, "samples.json"), encoding="utf-8"))


def main():
    samples = load_samples()
    tp = fp = tn = fn = 0
    misses = []
    for s in samples:
        score = run(s)
        flagged, bad = score >= THRESHOLD, s["label"] == "malicious"
        tp += flagged and bad; fp += flagged and not bad
        tn += (not flagged) and (not bad); fn += (not flagged) and bad
        if flagged != bad:
            misses.append((s["url"], s["label"], score))
    n = len(samples)
    pct = lambda a, b: round(100 * a / b, 1) if b else 0.0
    print(f"Samples: {n}  (malicious {tp+fn}, legitimate {tn+fp})  threshold: risk >= {THRESHOLD}")
    print(f"Accuracy {pct(tp+tn, n)}%  Precision {pct(tp, tp+fp)}%  Recall {pct(tp, tp+fn)}%")
    print(f"TP {tp}  FP {fp}  TN {tn}  FN {fn}")
    for u, l, sc in misses:
        print(f"  MISS [{l}] score {sc}: {u}")
    return {"accuracy": pct(tp+tn, n), "precision": pct(tp, tp+fp), "recall": pct(tp, tp+fn), "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": n}


if __name__ == "__main__":
    main()
