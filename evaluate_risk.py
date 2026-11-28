"""Measure how often the extension risk score agrees with known labels.

Input: a CSV with columns  name,label,manifest,purpose
  label    - "safe" or "unsafe" (what you know from the Web Store, review or code reading)
  manifest - path to a manifest.json (relative to the CSV file)
  purpose  - optional purpose id (for example ad_blocker); blank = auto

Output: a confusion table and the two numbers that matter most:
  false alarms  - safe extensions rated High
  misses        - unsafe extensions rated Low

Run:  python3 evaluate_risk.py eval/labels.csv
Manifest-only runs cannot see code, so they are capped at Medium by design; they show how the
permissions alone behave. Add package scans to measure the full pipeline.
"""
import csv
import json
import os
import sys

import analyzer
import risk_assessment as ra


def rate(row, base_dir):
    with open(os.path.join(base_dir, row["manifest"]), encoding="utf-8-sig") as handle:
        manifest = json.load(handle)
    result = analyzer.analyze_manifest(manifest, purpose_profile=(row.get("purpose") or "auto"))
    return ra.assess(result)["risk_level"]


def main(path):
    base = os.path.dirname(os.path.abspath(path))
    table = {("safe", lvl): 0 for lvl in ("Low", "Medium", "High")}
    table.update({("unsafe", lvl): 0 for lvl in ("Low", "Medium", "High")})
    rows = []
    with open(path, encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            label = row["label"].strip().lower()
            if label not in ("safe", "unsafe"):
                raise SystemExit(f"Unknown label for {row['name']}: {label}")
            level = rate(row, base)
            table[(label, level)] += 1
            rows.append((row["name"], label, level))
    print(f"{'extension':<28}{'label':<8}rated")
    for name, label, level in rows:
        flag = "  <- false alarm" if label == "safe" and level == "High" else "  <- miss" if label == "unsafe" and level == "Low" else ""
        print(f"{name:<28}{label:<8}{level}{flag}")
    print()
    print(f"{'':<10}{'Low':>6}{'Medium':>8}{'High':>6}")
    for label in ("safe", "unsafe"):
        print(f"{label:<10}" + "".join(f"{table[(label, lvl)]:>{w}}" for lvl, w in (("Low", 6), ("Medium", 8), ("High", 6))))
    safe_total = sum(table[("safe", l)] for l in ("Low", "Medium", "High"))
    unsafe_total = sum(table[("unsafe", l)] for l in ("Low", "Medium", "High"))
    if safe_total:
        print(f"\nFalse alarms (safe rated High): {table[('safe', 'High')]} of {safe_total}")
    if unsafe_total:
        print(f"Misses (unsafe rated Low): {table[('unsafe', 'Low')]} of {unsafe_total}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 evaluate_risk.py <labels.csv>")
    main(sys.argv[1])
