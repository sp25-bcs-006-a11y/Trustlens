"""Collect features for a labelled list of extensions (run on a machine with internet access).

  python evaluation/extensions/collect.py ids.csv features.jsonl [--crx-dir DIR] [--store] [--delay 1.5]

ids.csv has columns:  id,label   (label = malicious or benign;  an optional third column "note" is kept)
For each id the packaged extension is taken from --crx-dir (files named <id>.crx or <id>.zip) when
present, otherwise downloaded from Google's update service. Removed malicious extensions can NOT be
downloaded from Google any more, so for those you need an archive you already have (--crx-dir).
Nothing is executed; packages are only read. Failures are written to <output>.failures.csv.
"""
import argparse
import csv
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import extension_fetch
import extension_scanner
import extension_signals
import store_reputation


def load_blob(ext_id, crx_dir):
    if crx_dir:
        for ext in (".crx", ".zip"):
            path = os.path.join(crx_dir, ext_id + ext)
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    return fh.read(extension_scanner.MAX_PACKAGE_BYTES + 1), "local"
    return extension_fetch.fetch_crx(ext_id), "google"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ids_csv")
    ap.add_argument("out_jsonl")
    ap.add_argument("--crx-dir")
    ap.add_argument("--store", action="store_true", help="also fetch the Web Store listing (users, rating, age)")
    ap.add_argument("--delay", type=float, default=1.5, help="seconds between downloads (be polite)")
    args = ap.parse_args()

    done = set()
    if os.path.exists(args.out_jsonl):
        with open(args.out_jsonl, encoding="utf-8") as fh:
            done = {json.loads(line)["id"] for line in fh if line.strip()}
    fails = []
    with open(args.ids_csv, newline="", encoding="utf-8") as fh, open(args.out_jsonl, "a", encoding="utf-8") as out:
        for row in csv.DictReader(fh):
            ext_id, label = (row.get("id") or "").strip().lower(), (row.get("label") or "").strip().lower()
            if not ext_id or ext_id.startswith("#") or label not in {"malicious", "benign"} or ext_id in done:
                continue
            try:
                blob, source = load_blob(ext_id, args.crx_dir)
                scan = extension_scanner.scan_package(blob)
                store = None
                if args.store:
                    try:
                        store = store_reputation.check_extension(ext_id).get("profile")
                    except Exception:
                        store = None
                feats = extension_signals.features(scan["manifest"], scan, store)
                out.write(json.dumps({"id": ext_id, "label": label, "source": source, "note": row.get("note", ""),
                                      "version": str(scan["manifest"].get("version", "")), "features": feats}) + "\n")
                out.flush()
                print("ok  ", ext_id, label, source)
            except Exception as exc:  # keep going; record why
                fails.append((ext_id, label, str(exc)[:150]))
                print("FAIL", ext_id, str(exc)[:80])
            time.sleep(args.delay)
    if fails:
        with open(args.out_jsonl + ".failures.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "label", "reason"])
            w.writerows(fails)
        print(f"{len(fails)} failures written to {args.out_jsonl}.failures.csv")


if __name__ == "__main__":
    main()
