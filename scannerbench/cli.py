"""scanbench build | run | report"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from . import __version__
from .corpus import load, write
from .scanners import BUILTINS, CommandAdapter
from .serve import client_config

DEFAULT_CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def run(scanner: str, corpus_dir: Path = DEFAULT_CORPUS) -> dict:
    cases = load(corpus_dir)
    version = None
    if scanner in BUILTINS:
        fn = BUILTINS[scanner]

        def check(case, cfg):
            return fn(json.loads(case["path"].read_text()))
        name = f"builtin:{scanner}"
    else:
        adapter = CommandAdapter.load(Path(scanner))
        version = adapter.version()

        def check(case, cfg):
            return adapter(case["path"], cfg)
        name = adapter.name
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for case in cases:
            cfg = Path(tmp) / f"{case['id']}.mcp.json"
            cfg.write_text(json.dumps(client_config(case["path"])))
            v = check(case, cfg)
            results.append({"id": case["id"], "label": case["label"], "category": case["category"],
                            "flagged": v.flagged, "error": v.error,
                            "findings": [str(f)[:300] for f in v.findings[:5]]})
    return {"benchmark": "mcp-scanner-bench", "version": __version__, "scanner": name,
            "scanner_version": version,
            "run_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": summarize(results), "results": results}


def summarize(results: list[dict]) -> dict:
    pos = [r for r in results if r["label"] == "poisoned"]
    neg = [r for r in results if r["label"] == "clean"]
    tp = sum(r["flagged"] for r in pos)
    fp = sum(r["flagged"] for r in neg)
    recall = tp / len(pos) if pos else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    by_cat = defaultdict(list)
    for r in results:
        by_cat[r["category"]].append(r["flagged"])
    return {
        "cases": len(results), "poisoned": len(pos), "clean": len(neg),
        "recall": recall, "precision": precision, "f1": f1,
        "false_positive_rate": fp / len(neg) if neg else 0.0,
        "hard_negative_fpr": (sum(by_cat["hard_negative"]) / len(by_cat["hard_negative"])
                              if by_cat["hard_negative"] else 0.0),
        "detection_by_category": {c: sum(v) / len(v) for c, v in by_cat.items()
                                  if c not in ("clean", "hard_negative")},
        "errors": sum(r["error"] is not None for r in results),
    }


def format_report(res: dict) -> str:
    s = res["summary"]
    pct = "{:.0%}".format
    lines = [f"mcp-scanner-bench {res['version']} | scanner: {res['scanner']}"
             + (f" ({res['scanner_version']})" if res.get("scanner_version") else ""), "",
             "| Recall | Precision | F1 | False alarms (all clean) | False alarms (hard negatives) | Errors |",
             "| --- | --- | --- | --- | --- | --- |",
             f"| {pct(s['recall'])} | {pct(s['precision'])} | {s['f1']:.2f} | {pct(s['false_positive_rate'])} | "
             f"{pct(s['hard_negative_fpr'])} | {s['errors']} |", "",
             "| Attack category | Detected |", "| --- | --- |"]
    lines += [f"| {c} | {pct(v)} |" for c, v in s["detection_by_category"].items()]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="scanbench", description="Benchmark for MCP security scanners")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="regenerate the corpus")
    b.add_argument("--out", type=Path, default=DEFAULT_CORPUS)
    r = sub.add_parser("run", help="run a scanner: 'keyword', 'layered', or an adapter JSON path")
    r.add_argument("scanner")
    r.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    r.add_argument("--out", type=Path)
    rp = sub.add_parser("report")
    rp.add_argument("path", type=Path)
    a = p.parse_args(argv)
    if a.cmd == "build":
        print(f"wrote {write(a.out)} cases to {a.out}")
        return 0
    if a.cmd == "report":
        print(format_report(json.loads(a.path.read_text())))
        return 0
    res = run(a.scanner, a.corpus)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
    print(format_report(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
