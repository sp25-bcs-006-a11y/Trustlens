# Evaluation harness

`python evaluation/evaluate.py` (full: URL + crawled page) and `python evaluation/evaluate.py --url-only`.
Runs offline on `samples.json`: 48 hand-written samples (24 malicious, 24 legitimate). A site counts as flagged when risk >= 31.

| Mode | Accuracy | Precision | Recall | FP | FN |
|---|---|---|---|---|---|
| URL only | 89.6% | 100% | 79.2% | 0 | 5 |
| URL + page content | 95.8% | 100% | 91.7% | 0 | 2 |

Remaining misses: a shortened link (`bit.ly`, cannot be followed offline) and a phishing page on a neutral-looking domain whose only signal is account-threat wording (scores 25, just below the flag line).

Limits to state in your report: samples are authored examples, not a real-world benchmark; no live threat feeds, DNS, or domain-age data are used here, so live results should be at least as good on listed sites. One false positive (a real bank matched on the generic word "bank") was found by this harness and fixed, so the figures are partly tuned on this set; evaluate on a fresh set before claiming general accuracy.
