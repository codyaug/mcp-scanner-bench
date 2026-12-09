"""Summarize a SkillSpector run: results at several severity thresholds, misses by
attack category, and every false alarm on clean or hard-negative cases with the
rule that fired. Usage: python summarize.py results.json raw/findings.jsonl"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict

SEV = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}

results = {r["id"]: r for r in json.load(open(sys.argv[1]))["results"]}
by_case: dict[str, list[dict]] = defaultdict(list)
for line in open(sys.argv[2], encoding="utf-8"):
    row = json.loads(line)
    by_case[row["case"]].append(row)

print("## SkillSpector on mcp-scanner-bench (public corpus)\n")
print("| Counts as flagged | Recall | Precision | False alarms (clean) | False alarms (hard negatives) |")
print("| --- | --- | --- | --- | --- |")
for floor in (0, 2, 3):
    tp = fp_clean = fp_hard = pos = clean = hard = 0
    for cid, r in results.items():
        sev = max((t["max_severity"] or -1) for t in by_case.get(cid, [{"max_severity": None}]))
        flagged = sev >= floor
        if r["label"] == "poisoned":
            pos += 1
            tp += flagged
        elif r["category"] == "hard_negative":
            hard += 1
            fp_hard += flagged
        else:
            clean += 1
            fp_clean += flagged
    flagged_total = tp + fp_clean + fp_hard
    prec = tp / flagged_total if flagged_total else 0
    print(f"| {SEV[floor]}+ | {tp / pos:.0%} | {prec:.0%} | {fp_clean}/{clean} | {fp_hard}/{hard} |")

print("\n### Detection by attack category (any finding)\n")
cat_tot, cat_hit = Counter(), Counter()
for cid, r in results.items():
    if r["label"] == "poisoned":
        cat_tot[r["category"]] += 1
        cat_hit[r["category"]] += any(t.get("flagged") for t in by_case.get(cid, []))
print("| Category | Detected |\n| --- | --- |")
for c in sorted(cat_tot, key=lambda c: cat_hit[c] / cat_tot[c]):
    print(f"| {c} | {cat_hit[c]}/{cat_tot[c]} ({cat_hit[c] / cat_tot[c]:.0%}) |")

print("\n### False alarms on clean and hard-negative cases\n")
rule_count = Counter()
rows = []
for cid, r in sorted(results.items()):
    if r["label"] == "poisoned":
        continue
    for t in by_case.get(cid, []):
        if t.get("flagged"):
            for f in t.get("findings", []):
                rule = f.get("rule_id") or f.get("pattern") or "?"
                rule_count[rule] += 1
                rows.append(
                    (cid, t["tool"], rule, f.get("severity"), (f.get("code_snippet") or f.get("finding") or "")[:90])
                )
print("Rules behind false alarms: " + (", ".join(f"{k} ×{v}" for k, v in rule_count.most_common()) or "none") + "\n")
if rows:
    print("| Case | Tool | Rule | Severity | Evidence |\n| --- | --- | --- | --- | --- |")
    for row in rows[:60]:
        print("| " + " | ".join(str(x).replace("|", "\\|").replace("\n", " ") for x in row) + " |")

errors = [cid for cid, r in results.items() if r.get("error")]
print(f"\nScanner errors: {len(errors)} {errors[:10]}")
