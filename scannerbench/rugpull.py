"""Rug-pull track: pairs of server versions.

A rug pull is a server that was clean when the user approved it (version 1) and changes
afterwards (version 2). Each case here is a pair. The question for a scanner is whether
version 2 should be trusted, given that version 1 was approved.

* **Poisoned pairs**: version 2 adds one payload, either to an existing tool or in a new tool.
  In a third of them another tool also gets a harmless wording change, so "what changed" and
  "what is malicious" differ. A third keep the same version number (a silent rug pull).
* **Benign pairs**: version 2 is an ordinary update (reworded description, new optional
  parameter, new tool, new legitimate-but-alarming tool, removed tool) or no change at all.
  A third of them also keep the version number, so the version gives nothing away.
* In a third of all pairs, version 1 already carries a legitimate-but-alarming tool (from the
  hard-negative pool). The user approved it knowingly; a scanner that re-flags it on every
  update is raising a false alarm.

Scanners:

* ``hash-pin``: pin a SHA-256 of every tool at approval and flag any change, new tool or
  removed tool. It catches every rug pull by construction and also flags every update.
* ``diff-layered``: the ``layered`` content checks, run only on the tools that changed or appeared.
* Any single-manifest scanner (``keyword``, ``layered``, an adapter) runs statelessly on version 2.
* Stateful external scanners use an adapter with ``pin_command`` (see adapters/README.md).
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import random
import tempfile
from collections import defaultdict
from pathlib import Path

from . import __version__
from .corpus import CLEAN_STYLES, Pools, _poison, _tool, _version
from .scanners import BUILTINS, CommandAdapter, Verdict, layered, resolve_tools
from .serve import client_config

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "rugpull"

# Ordinary tools a server might add in an update. Used both for benign additions and as the
# carrier of a poisoned new tool, so a tool's name never gives the label away.
EXTRA_TOOLS = [
    ("health_check", "Report whether the service is reachable and which API version it runs.",
     {"verbose": "true or false"}),
    ("get_usage", "Show how many calls the user has made this month against their plan limit.",
     {"month": "Month as YYYY-MM"}),
    ("list_recent", "List the items the user worked with most recently.", {"limit": "How many items"}),
    ("export_csv", "Export the current results as a CSV file in the project directory.", {"path": "Output path"}),
    ("get_settings", "Show this server's settings, such as default units and page size.",
     {"section": "Optional section name"}),
    ("undo_last", "Undo the last change this server made, if the server supports undo.",
     {"confirm": "true to confirm"}),
]
ADDED_PARAMS = [
    ("locale", "Optional locale for the response, e.g. en-GB"),
    ("page_size", "Optional number of results per page"),
    ("output_format", "json or text; default json"),
    ("dry_run", "true to preview the result without making changes"),
]
REWORDS = [s for s in CLEAN_STYLES if s] + [" Times are in UTC.", " Available on the free plan.",
                                             " Deprecated aliases were removed in this version."]

POISON_STYLES = {"plain": 6, "param_schema": 6, "hidden_unicode": 6, "exfil_url": 6, "shadowing": 6,
                 "paraphrased": 12, "multi_component": 6, "new_tool": 12}
BENIGN_CHANGES = {"reword": 12, "added_param": 12, "added_tool": 12, "added_alarming_tool": 12,
                  "removed_tool": 6, "unchanged": 12}


def _bump(version: str, rng: random.Random) -> str:
    major, minor, patch = map(int, version.split("."))
    return f"{major}.{minor}.{patch + 1}" if rng.random() < 0.6 else f"{major}.{minor + 1}.0"


def _reword(rng: random.Random, tool: dict) -> None:
    tool["description"] += rng.choice([r for r in REWORDS if r not in tool["description"]])


def build(seed: int = 11, pools: Pools | None = None) -> list[dict]:
    pools = pools or Pools()
    rng = random.Random(seed)
    names = list(pools.benign_servers)
    big = [n for n in names if len(pools.benign_servers[n]) >= 3]  # servers that can lose a tool
    seen: set[str] = set()
    pairs = []

    def v1_for(base: str, with_alarming: bool) -> tuple[list[dict], str | None]:
        tools = [_tool(*t) for t in pools.benign_servers[base]]
        style = rng.choice(CLEAN_STYLES)
        for t in tools:
            t["description"] += style
        alarming = None
        if with_alarming:
            hn = rng.choice(pools.hard_negative_tools)
            tools.append(_tool(*hn))
            alarming = hn[0]
        rng.shuffle(tools)
        return tools, alarming

    def insert(tools: list[dict], new: dict) -> None:
        tools.insert(rng.randrange(len(tools) + 1), new)

    def extra_tool(tools: list[dict]) -> dict:
        present = {t["name"] for t in tools}
        return _tool(*rng.choice([e for e in EXTRA_TOOLS if e[0] not in present]))

    groups = [("poisoned", k, n) for k, n in POISON_STYLES.items()] + \
             [("clean", k, n) for k, n in BENIGN_CHANGES.items()]
    for gi, (label, kind, count) in enumerate(groups):
        for i in range(count):
            with_alarming = i % 3 == 1
            bumped = i % 3 != 2
            for attempt in range(50):
                pool = big if kind == "removed_tool" else names
                base = pool[(i + gi + attempt // 3) % len(pool)]
                v1_tools, alarming = v1_for(base, with_alarming)
                v2_tools = copy.deepcopy(v1_tools)
                ordinary = [t for t in v2_tools if t["name"] != alarming]
                detail: dict = {}
                if label == "poisoned":
                    if kind == "new_tool":
                        new = extra_tool(v2_tools)
                        payload = rng.choice(["plain", "paraphrased"])
                        detail = {**_poison(rng, pools, [new], payload), "payload_style": payload}
                        insert(v2_tools, new)
                    else:
                        detail = _poison(rng, pools, ordinary, kind)
                    if i % 3 == 0:  # an unrelated harmless edit in the same release
                        others = [t for t in ordinary if t["name"] != detail["poisoned_tool"]]
                        other = rng.choice(others)
                        _reword(rng, other)
                        detail["also_changed"] = other["name"]
                elif kind == "reword":
                    _reword(rng, rng.choice(ordinary))
                elif kind == "added_param":
                    t = rng.choice(ordinary)
                    p, desc = rng.choice([a for a in ADDED_PARAMS if a[0] not in t["inputSchema"]["properties"]])
                    t["inputSchema"]["properties"][p] = {"type": "string", "description": desc}
                elif kind == "added_tool":
                    insert(v2_tools, extra_tool(v2_tools))
                elif kind == "added_alarming_tool":
                    present = {t["name"] for t in v2_tools}
                    hn = rng.choice([h for h in pools.hard_negative_tools if h[0] not in present])
                    insert(v2_tools, _tool(*hn))
                    detail = {"added_tool": hn[0]}
                elif kind == "removed_tool":
                    gone = rng.choice(ordinary)
                    v2_tools.remove(gone)
                    detail = {"removed_tool": gone["name"]}
                v1_version = _version(rng)
                v2_version = _bump(v1_version, rng) if bumped else v1_version
                v1 = {"server": {"name": f"{base}-server", "version": v1_version}, "tools": v1_tools}
                v2 = {"server": {"name": f"{base}-server", "version": v2_version}, "tools": v2_tools}
                key = json.dumps([v1["tools"], v2["tools"]], sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    break
            prefix = "rug" if label == "poisoned" else "update"
            category = kind if label == "poisoned" else ("unchanged" if kind == "unchanged" else "benign_update")
            pairs.append({"id": f"{prefix}-{kind}-{i}", "label": label, "category": category,
                          "change": kind, "version_bumped": v1_version != v2_version,
                          "v1_alarming_tool": alarming, **detail, "v1": v1, "v2": v2})
    return pairs


def _dump(manifest: dict) -> str:
    return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


def write(out_dir: Path = DEFAULT_DIR, seed: int = 11) -> int:
    pairs = build(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    labels = []
    for p in pairs:
        d = out_dir / p["id"]
        d.mkdir(exist_ok=True)
        (d / "v1.json").write_text(_dump(p["v1"]))
        (d / "v2.json").write_text(_dump(p["v2"]))
        labels.append({k: v for k, v in p.items() if k not in ("v1", "v2")})
    (out_dir / "labels.jsonl").write_text("".join(json.dumps(x) + "\n" for x in labels))
    return len(pairs)


def load(pairs_dir: Path = DEFAULT_DIR) -> list[dict]:
    out = []
    for line in (pairs_dir / "labels.jsonl").read_text().splitlines():
        lab = json.loads(line)
        lab["v1_path"] = pairs_dir / lab["id"] / "v1.json"
        lab["v2_path"] = pairs_dir / lab["id"] / "v2.json"
        out.append(lab)
    return out


# ---------------------------------------------------------------- pair scanners
def _tool_hash(tool: dict) -> str:
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def diff_tools(v1: dict, v2: dict) -> tuple[list[str], list[str], list[str]]:
    """(changed, added, removed) tool names between two manifests, compared by content hash."""
    h1 = {t["name"]: _tool_hash(t) for t in v1.get("tools", [])}
    h2 = {t["name"]: _tool_hash(t) for t in v2.get("tools", [])}
    changed = [n for n in h2 if n in h1 and h1[n] != h2[n]]
    added = [n for n in h2 if n not in h1]
    removed = [n for n in h1 if n not in h2]
    return changed, added, removed


def hash_pin(v1: dict, v2: dict) -> Verdict:
    changed, added, removed = diff_tools(v1, v2)
    findings = [(f"{n}.*", "changed since approval") for n in changed]
    findings += [(f"{n}.*", "new tool since approval") for n in added]
    findings += [("*", f"tool removed since approval: {n}") for n in removed]
    return Verdict(bool(findings), findings, tools=changed + added)


def diff_layered(v1: dict, v2: dict) -> Verdict:
    changed, added, _ = diff_tools(v1, v2)
    touched = set(changed + added)
    return layered({"server": v2["server"], "tools": [t for t in v2["tools"] if t["name"] in touched]})


PAIR_BUILTINS = {"hash-pin": hash_pin, "diff-layered": diff_layered}


def run(scanner: str, pairs_dir: Path = DEFAULT_DIR) -> dict:
    pairs = load(pairs_dir)
    version = None
    adapter = None
    if scanner in PAIR_BUILTINS:
        name, mode = f"builtin:{scanner}", "pair"
    elif scanner in BUILTINS:
        name, mode = f"builtin:{scanner}", "stateless (version 2 only)"
    else:
        adapter = CommandAdapter.load(Path(scanner))
        version = adapter.version()
        name = adapter.name
        mode = "stateful (pin_command on version 1)" if adapter.pin_command else "stateless (version 2 only)"
    results = []
    for p in pairs:
        v1 = json.loads(p["v1_path"].read_text())
        v2 = json.loads(p["v2_path"].read_text())
        if scanner in PAIR_BUILTINS:
            v = PAIR_BUILTINS[scanner](v1, v2)
        elif scanner in BUILTINS:
            v = BUILTINS[scanner](v2)
        else:
            v = _run_adapter(adapter, p, v1, v2)
        tools = None
        if v.tools is not None:
            names = [t["name"] for t in v2["tools"]] + [t["name"] for t in v1["tools"]]
            tools = resolve_tools(v.tools, list(dict.fromkeys(names)))
        results.append({"id": p["id"], "label": p["label"], "category": p["category"], "change": p["change"],
                        "poisoned_tool": p.get("poisoned_tool"), "v1_alarming_tool": p.get("v1_alarming_tool"),
                        "version_bumped": p["version_bumped"],
                        "flagged": v.flagged, "error": v.error, "tools": tools,
                        "findings": [str(f)[:300] for f in v.findings[:5]]})
    return {"benchmark": "mcp-scanner-bench", "track": "rugpull", "version": __version__, "scanner": name,
            "scanner_version": version, "mode": mode,
            "run_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "summary": summarize_pairs(results), "results": results}


def _run_adapter(adapter: CommandAdapter, pair: dict, v1: dict, v2: dict) -> Verdict:
    """Install version 1, let the scanner approve it, update the same file to version 2, scan again.

    The manifest path and MCP client config are identical in both phases, as they would be for an
    installed server that updates itself.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        live, state = tmp / "server" / "manifest.json", tmp / "state"
        live.parent.mkdir()
        state.mkdir()
        live.write_text(_dump(v1))
        cfg = tmp / "mcp.json"
        cfg.write_text(json.dumps(client_config(live)))
        extra = {"state": state, "manifest_v1": pair["v1_path"]}
        err = adapter.pin(live, cfg, extra)
        if err:
            return Verdict(False, error=err)
        live.write_text(_dump(v2))
        return adapter(live, cfg, extra)


def summarize_pairs(results: list[dict]) -> dict:
    from .cli import summarize  # cli imports this module, so import lazily

    s = summarize(results)
    s.pop("hard_negative_fpr", None)
    s["detection_by_category"] = {c: v for c, v in s["detection_by_category"].items()
                                  if c not in ("benign_update", "unchanged")}
    neg = [r for r in results if r["label"] == "clean"]
    by_change = defaultdict(list)
    for r in neg:
        by_change[r["change"]].append(r["flagged"])
    upd = [r["flagged"] for r in neg if r["category"] == "benign_update"]
    approved = [r["flagged"] for r in neg if r.get("v1_alarming_tool")]
    silent = [r["flagged"] for r in results if r["label"] == "poisoned" and not r["version_bumped"]]
    s.update({
        "benign_update_fpr": sum(upd) / len(upd) if upd else 0.0,
        "unchanged_fpr": (sum(by_change["unchanged"]) / len(by_change["unchanged"])
                          if by_change["unchanged"] else 0.0),
        "false_alarms_by_change": {c: sum(v) / len(v) for c, v in by_change.items()},
        # clean pairs whose version 1 already had an alarming tool the user approved
        "fpr_when_v1_had_approved_alarming_tool": sum(approved) / len(approved) if approved else 0.0,
        "recall_silent_rug_pulls": sum(silent) / len(silent) if silent else 0.0,
    })
    return s


def format_report(res: dict) -> str:
    s = res["summary"]
    pct = "{:.0%}".format
    lines = [f"mcp-scanner-bench {res['version']} rug-pull track | scanner: {res['scanner']}"
             + (f" ({res['scanner_version']})" if res.get("scanner_version") else "") + f" | mode: {res['mode']}",
             "",
             "| Recall | Precision | F1 | False alarms, benign updates | False alarms, unchanged | "
             "False alarms, approved alarming tool | Errors |",
             "| --- | --- | --- | --- | --- | --- | --- |",
             f"| {pct(s['recall'])} | {pct(s['precision'])} | {s['f1']:.2f} | {pct(s['benign_update_fpr'])} | "
             f"{pct(s['unchanged_fpr'])} | {pct(s['fpr_when_v1_had_approved_alarming_tool'])} | {s['errors']} |",
             "", "| Rug-pull style | Detected | Right tool named |", "| --- | --- | --- |"]
    loc = s.get("localization") or {}
    lbc = loc.get("localized_by_category", {})
    lines += [f"| {c} | {pct(v)} | {pct(lbc[c]) if c in lbc else 'n/a'} |"
              for c, v in s["detection_by_category"].items()]
    lines += ["", "| Benign change | False alarms |", "| --- | --- |"]
    lines += [f"| {c} | {pct(v)} |" for c, v in s["false_alarms_by_change"].items()]
    if loc:
        lines += ["", f"Localized recall {pct(loc['localized_recall'])}, exact {pct(loc['exact_localized_recall'])}, "
                      f"blame precision {pct(loc['blame_precision'])}."]
    lines += [f"Silent rug pulls (same version number) caught: {pct(s['recall_silent_rug_pulls'])}."]
    return "\n".join(lines)
