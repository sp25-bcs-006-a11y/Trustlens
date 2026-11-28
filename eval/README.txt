Risk evaluation set
===================
labels.csv is a TEMPLATE with four invented examples (marked EXAMPLE). Its numbers say nothing
about real accuracy. To measure reliability:

1. Pick 30-50 real extensions you can judge: well-known safe ones (password managers, ad blockers,
   tab tools), and known-bad ones from published reports or removal notices.
2. For each, save its manifest.json (unzip the .crx/.zip from its package) into eval/manifests/.
3. Record label "safe" or "unsafe", and the purpose if you know it (blank = auto).
4. Run:  python3 evaluate_risk.py eval/labels.csv
5. Read the false-alarm count (safe rated High) and the miss count (unsafe rated Low).
   Tune only after you have seen the errors, and keep a separate set you do not tune against.

Manifest-only results are capped at Medium by design. A fair test of High needs package code scans.
