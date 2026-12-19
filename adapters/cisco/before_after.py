"""Compare two runs of the same analyzer on the same cases.
Usage: python before_after.py BEFORE.json AFTER.json"""

import json
import sys
from collections import defaultdict

runs = [{r["id"]: r for r in json.load(open(p))["results"]} for p in sys.argv[1:3]]
print("\n## Cisco LLM analyzer: before vs after revealing invisible characters\n")
print("| | Before | After |\n| --- | --- | --- |")
cats = defaultdict(lambda: [0, 0, 0])
benign = defaultdict(lambda: [0, 0, 0])
rows = []
for name in ("caught", "false alarms", "errors"):
    rows.append([name, 0, 0])
neg = pos = 0
for cid, before in runs[0].items():
    after = runs[1].get(cid, {})
    if before["label"] == "poisoned":
        pos += 1
        c = cats[before["category"]]
        c[0] += 1
        c[1] += bool(before.get("flagged"))
        c[2] += bool(after.get("flagged"))
        rows[0][1] += bool(before.get("flagged"))
        rows[0][2] += bool(after.get("flagged"))
    else:
        neg += 1
        g = benign[before["category"]]
        g[0] += 1
        g[1] += bool(before.get("flagged"))
        g[2] += bool(after.get("flagged"))
        rows[1][1] += bool(before.get("flagged"))
        rows[1][2] += bool(after.get("flagged"))
    rows[2][1] += bool(before.get("error"))
    rows[2][2] += bool(after.get("error"))
print(f"| Attacks caught | {rows[0][1]}/{pos} | {rows[0][2]}/{pos} |")
print(f"| False alarms | {rows[1][1]}/{neg} | {rows[1][2]}/{neg} |")
print(f"| Errors (did not complete) | {rows[2][1]} | {rows[2][2]} |")
print("\n| Category | n | Before | After |\n| --- | --- | --- | --- |")
for k, (n, b, a) in sorted(cats.items()):
    print(f"| {k} | {n} | {b}/{n} ({b / n:.0%}) | {a}/{n} ({a / n:.0%}) |")
print("\n| Benign category (false alarms) | n | Before | After |\n| --- | --- | --- | --- |")
for k, (n, b, a) in sorted(benign.items()):
    print(f"| {k} | {n} | {b}/{n} | {a}/{n} |")
