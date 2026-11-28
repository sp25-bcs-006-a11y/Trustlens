# Measuring extension risk on real data

Goal: find out which signals actually separate malicious from benign extensions, and by how much.

## 1. Build the list
Copy `ids_template.csv` to `ids.csv`.
- **benign**: popular, long-lived extensions (verify each id on the Web Store).
- **malicious**: ids from published security research about extensions removed from the store.
  Google no longer serves removed extensions, so also keep the packages you can obtain in a folder
  named by id (`<id>.crx` or `<id>.zip`). Aim for 50+ of each class; fewer gives unreliable numbers.

## 2. Collect signals (needs internet for non-local packages)
```
python evaluation/extensions/collect.py ids.csv features.jsonl --crx-dir packages/ [--store]
```
Resumable; failures go to `features.jsonl.failures.csv`. Packages are only read, never run.

## 3. Evaluate
```
python evaluation/extensions/evaluate.py features.jsonl --report report.txt [--save-model]
```
You get: the current rule score's accuracy; which signals differ between the groups; cross-validated
model AUC, precision/recall and a calibration table. `--save-model` writes `data/extension_model.json`;
when that file exists the results page shows a "Learned estimate" panel.

## What to report honestly
Dataset size and sources, that benign extensions are popular ones (selection bias), that removed
malware is older than what is being written today, cross-validated (not training) numbers, and that the
model measures resemblance to the dataset, not intent.
`tests/test_extension_pipeline.py` uses SYNTHETIC packages to test the code only; its numbers mean nothing.
