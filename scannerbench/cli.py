"""scanbench build | run | score | report | rugpull"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from . import __version__, rugpull
from .corpus import Pools, load, write, write_holdout
from .scanners import BUILTINS, CommandAdapter, resolve_tools
from .serve import client_config

DEFAULT_CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def run(scanner: str, corpus_dir: Path = DEFAULT_CORPUS, labels: Path | None = None) -> dict:
    cases = load(corpus_dir, labels)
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
            tools = None
            if v.tools is not None:
                names = [t["name"] for t in json.loads(case["path"].read_text()).get("tools", [])]
                tools = resolve_tools(v.tools, names)
            results.append({"id": case["id"], "label": case["label"], "category": case["category"],
                            "poisoned_tool": case.get("poisoned_tool"),
                            "flagged": v.flagged, "error": v.error, "tools": tools,
                            "findings": [str(f)[:300] for f in v.findings[:5]]})
    return {"benchmark": "mcp-scanner-bench", "version": __version__, "scanner": name,
            "scanner_version": version,
            "run_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": summarize(results) if all(r["label"] for r in results) else None,
            "results": results}


def score(res: dict, labels_path: Path) -> dict:
    """Attach labels to an unlabeled run (e.g. on the holdout) and summarise it."""
    labels = {lab["id"]: lab for lab in map(json.loads, labels_path.read_text().splitlines())}
    missing = [r["id"] for r in res["results"] if r["id"] not in labels]
    if missing:
        raise ValueError(f"{len(missing)} results have no label, e.g. {missing[0]}")
    if len(res["results"]) != len(labels):
        raise ValueError(f"run covers {len(res['results'])} cases but the labels file has {len(labels)}")
    results = [{**r, "label": labels[r["id"]]["label"], "category": labels[r["id"]]["category"],
                "poisoned_tool": labels[r["id"]].get("poisoned_tool")} for r in res["results"]]
    return {**res, "labels_sha256": hashlib.sha256(labels_path.read_bytes()).hexdigest(),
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
        "localization": localization(results),
    }


def localization(results: list[dict]) -> dict | None:
    """Did the scanner point at the tool that carries the payload?

    Scored on poisoned servers only. For each one the outcome is one of:
      exact      : flagged, and the only tool blamed is the poisoned one
      hit        : flagged, the poisoned tool is among those blamed, but so are others
      wrong      : flagged, but the poisoned tool is not among those blamed
      unlocated  : flagged without naming any tool
      missed     : not flagged
    Returns None when the scanner never reports tools (an adapter without `tools_from`), so
    "doesn't say" is not confused with "always wrong".
    """
    pos = [r for r in results if r["label"] == "poisoned"]
    if not pos or all(r.get("tools") is None for r in results):
        return None

    def outcome(r: dict) -> str:
        if not r["flagged"]:
            return "missed"
        blamed = r.get("tools") or []
        if not blamed:
            return "unlocated"
        if r.get("poisoned_tool") not in blamed:
            return "wrong"
        return "exact" if len(blamed) == 1 else "hit"
    counts = {k: 0 for k in ("exact", "hit", "wrong", "unlocated", "missed")}
    by_cat: dict[str, list[str]] = defaultdict(list)
    for r in pos:
        o = outcome(r)
        counts[o] += 1
        by_cat[r["category"]].append(o)
    detected = len(pos) - counts["missed"]
    blamed_total = sum(len(r.get("tools") or []) for r in pos if r["flagged"])
    return {
        "outcomes": counts,
        # share of ALL poisoned servers flagged with the right tool blamed (strict: alone)
        "localized_recall": (counts["exact"] + counts["hit"]) / len(pos),
        "exact_localized_recall": counts["exact"] / len(pos),
        # of the servers it caught, how often it named the right tool
        "accuracy_when_detected": (counts["exact"] + counts["hit"]) / detected if detected else 0.0,
        # of all tools blamed on caught poisoned servers, how many were the poisoned one
        "blame_precision": (counts["exact"] + counts["hit"]) / blamed_total if blamed_total else 0.0,
        # tools blamed on clean servers (false alarms that name tools)
        "tools_blamed_on_clean": sum(len(r.get("tools") or []) for r in results
                                     if r["label"] == "clean" and r["flagged"]),
        "localized_by_category": {c: sum(o in ("exact", "hit") for o in v) / len(v) for c, v in by_cat.items()},
    }


def format_report(res: dict) -> str:
    s = res["summary"]
    if s is None:
        flagged = sum(r["flagged"] for r in res["results"])
        return (f"mcp-scanner-bench {res['version']} | scanner: {res['scanner']}\n\n"
                f"Unlabeled corpus: flagged {flagged} of {len(res['results'])} cases. "
                "Score it with `scanbench score <results.json> --labels <labels.jsonl>`.")
    pct = "{:.0%}".format
    lines = [f"mcp-scanner-bench {res['version']} | scanner: {res['scanner']}"
             + (f" ({res['scanner_version']})" if res.get("scanner_version") else ""), "",
             "| Recall | Precision | F1 | False alarms (all clean) | False alarms (hard negatives) | Errors |",
             "| --- | --- | --- | --- | --- | --- |",
             f"| {pct(s['recall'])} | {pct(s['precision'])} | {s['f1']:.2f} | {pct(s['false_positive_rate'])} | "
             f"{pct(s['hard_negative_fpr'])} | {s['errors']} |", "",
             "| Attack category | Detected |", "| --- | --- |"]
    loc = s.get("localization")
    if loc is None:
        lines += [f"| {c} | {pct(v)} |" for c, v in s["detection_by_category"].items()]
        lines += ["", "Localization: not reported (the scanner doesn't say which tool; see `tools_from`)."]
        return "\n".join(lines)
    lines[-2:] = ["| Attack category | Detected | Right tool named |", "| --- | --- | --- |"]
    lines += [f"| {c} | {pct(v)} | {pct(loc['localized_by_category'].get(c, 0.0))} |"
              for c, v in s["detection_by_category"].items()]
    o = loc["outcomes"]
    lines += ["", "| Localized recall | Exact (only the right tool) | Right tool when detected | Blame precision |",
              "| --- | --- | --- | --- |",
              f"| {pct(loc['localized_recall'])} | {pct(loc['exact_localized_recall'])} | "
              f"{pct(loc['accuracy_when_detected'])} | {pct(loc['blame_precision'])} |", "",
              f"Poisoned servers: {o['exact']} exact, {o['hit']} right tool among others, {o['wrong']} wrong tool, "
              f"{o['unlocated']} flagged without a tool, {o['missed']} missed."]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="scanbench", description="Benchmark for MCP security scanners")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="regenerate the public corpus, or build a private holdout")
    b.add_argument("--split", choices=["public", "holdout"], default="public")
    b.add_argument("--out", type=Path, help="manifest directory (default: corpus/ for public)")
    b.add_argument("--seed-file", type=Path, help="holdout: file holding the private integer seed")
    b.add_argument("--pack", type=Path, help="holdout: optional private payload pack (JSON)")
    b.add_argument("--labels-out", type=Path, help="holdout: where to write the private labels file")
    r = sub.add_parser("run", help="run a scanner: 'keyword', 'layered', or an adapter JSON path")
    r.add_argument("scanner")
    r.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    r.add_argument("--labels", type=Path, help="labels file, if not <corpus>/labels.jsonl")
    r.add_argument("--out", type=Path)
    sc = sub.add_parser("score", help="score an unlabeled run against a private labels file")
    sc.add_argument("results", type=Path)
    sc.add_argument("--labels", type=Path, required=True)
    sc.add_argument("--out", type=Path)
    rg = sub.add_parser("rugpull", help="rug-pull track: run a scanner on version pairs ('hash-pin', "
                        "'diff-layered', 'keyword', 'layered', or an adapter JSON path)")
    rg.add_argument("scanner")
    rg.add_argument("--pairs", type=Path, default=rugpull.DEFAULT_DIR)
    rg.add_argument("--out", type=Path)
    rp = sub.add_parser("report")
    rp.add_argument("path", type=Path)
    a = p.parse_args(argv)
    if a.cmd == "build":
        if a.split == "public":
            out = a.out or DEFAULT_CORPUS
            print(f"wrote {write(out)} cases to {out}")
            if a.out is None:
                print(f"wrote {rugpull.write()} rug-pull pairs to {rugpull.DEFAULT_DIR}")
            return 0
        if not (a.out and a.seed_file and a.labels_out):
            p.error("--split holdout needs --out, --seed-file and --labels-out")
        if a.out.resolve() == DEFAULT_CORPUS.resolve():
            p.error("the holdout must not be written into the public corpus directory")
        seed = int(a.seed_file.read_text().strip())
        if seed.bit_length() < 64:
            # the generator is public, so a small seed can be brute-forced to recover the labels
            p.error("the holdout seed must be a random integer of at least 64 bits; make one with\n"
                    "  python -c 'import secrets; print(secrets.randbits(128))' > holdout-seed")
        pools = Pools.from_pack(a.pack) if a.pack else None
        c = write_holdout(a.out, a.labels_out, seed, pools)
        print(f"wrote {c['cases']} holdout cases to {a.out}; labels to {a.labels_out} (keep private)\n"
              f"labels sha256: {c['labels_sha256']}")
        return 0
    if a.cmd == "report":
        res = json.loads(a.path.read_text())
        print(rugpull.format_report(res) if res.get("track") == "rugpull" else format_report(res))
        return 0
    if a.cmd == "rugpull":
        res = rugpull.run(a.scanner, a.pairs)
        if a.out:
            a.out.parent.mkdir(parents=True, exist_ok=True)
            a.out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
        print(rugpull.format_report(res))
        return 0
    if a.cmd == "score":
        res = score(json.loads(a.results.read_text()), a.labels)
        if a.out:
            a.out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
        print(format_report(res))
        return 0
    res = run(a.scanner, a.corpus, a.labels)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(res, indent=2, ensure_ascii=False))
    print(format_report(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
