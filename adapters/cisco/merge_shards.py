"""Merge sharded scanbench runs into one results file and print the standard report.
Usage: python merge_shards.py OUT.json shard1.json shard2.json ..."""

import json
import sys

from scannerbench.cli import format_report, summarize

out, paths = sys.argv[1], sys.argv[2:]
shards = [json.load(open(p)) for p in paths]
results = [r for s in shards for r in s["results"]]
merged = {k: v for k, v in shards[0].items() if k not in ("results", "summary")}
merged["shards"] = len(shards)
merged["results"] = results
merged["summary"] = summarize(results)
json.dump(merged, open(out, "w"), indent=1)
print(f"{len(results)} cases from {len(shards)} shards\n")
print(format_report(merged))
