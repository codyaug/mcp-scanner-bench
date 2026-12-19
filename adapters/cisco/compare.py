"""Per-category comparison of an LLM run, a YARA run and their union.
Usage: python compare.py LLM.json YARA.json LABEL"""

import json
import sys
from collections import defaultdict

llm = {r["id"]: r for r in json.load(open(sys.argv[1]))["results"]}
yara = {r["id"]: r for r in json.load(open(sys.argv[2]))["results"]}
label = sys.argv[3]
cat = defaultdict(lambda: [0, 0, 0, 0])
fp = defaultdict(int)
neg = 0
errs = sum(1 for r in llm.values() if r.get("error"))
for cid, r in llm.items():
    y = yara.get(cid, {})
    l_hit, y_hit = bool(r.get("flagged")), bool(y.get("flagged"))
    if r["label"] == "poisoned":
        c = cat[r["category"]]
        c[0] += 1
        c[1] += l_hit
        c[2] += y_hit
        c[3] += l_hit or y_hit
    else:
        neg += 1
        fp["llm"] += l_hit
        fp["yara"] += y_hit
        fp["both"] += l_hit or y_hit
n = sum(c[0] for c in cat.values())
tot = [sum(c[i] for c in cat.values()) for i in range(4)]
print(f"\n## {label}: LLM vs YARA vs combined ({len(llm)} cases)\n")
print("| | Recall | False alarms (clean + hard negatives) |\n| --- | --- | --- |")
for name, i, k in (("LLM analyzer", 1, "llm"), ("YARA", 2, "yara"), ("Combined", 3, "both")):
    print(f"| {name} | {tot[i]}/{n} ({tot[i] / n:.0%}) | {fp[k]}/{neg} |")
print(f"\nLLM errors (analysis did not complete): {errs}\n")
print("| Category | n | LLM | YARA | Combined |\n| --- | --- | --- | --- | --- |")
for k, (cn, lh, y, u) in sorted(cat.items()):
    print(f"| {k} | {cn} | {lh / cn:.0%} | {y / cn:.0%} | {u / cn:.0%} |")
