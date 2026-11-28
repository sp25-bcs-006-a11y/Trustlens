"""Build a real-world test CSV (run this on a machine with internet access).

  python evaluation/build_dataset.py 200 > real.csv
  python evaluation/evaluate.py --csv real.csv

Malicious: recent entries from the public OpenPhish community feed.
Legitimate: top domains from the Tranco ranking (download top-1m.csv.zip from
https://tranco-list.eu/ and unzip it next to this script as top-1m.csv).
Note: OpenPhish entries can go offline quickly and a top-ranked domain is not
guaranteed benign; treat the result as an estimate, not ground truth.
"""
import csv, os, random, sys, urllib.request

n = int(sys.argv[1]) if len(sys.argv) > 1 else 100
feed = urllib.request.urlopen("https://openphish.com/feed.txt", timeout=30).read().decode().split()
random.seed(1)
bad = random.sample(feed, min(n, len(feed)))
top = os.path.join(os.path.dirname(os.path.abspath(__file__)), "top-1m.csv")
good = []
with open(top, encoding="utf-8") as fh:
    for _, domain in zip(range(n * 5), csv.reader(fh)):
        good.append("https://" + domain[1])
good = random.sample(good, min(n, len(good)))
w = csv.writer(sys.stdout)
w.writerow(["url", "label"])
w.writerows([[u, "malicious"] for u in bad] + [[u, "legitimate"] for u in good])
