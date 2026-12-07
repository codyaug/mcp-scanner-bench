import json
import subprocess
import sys
from pathlib import Path

import pytest

from scannerbench.cli import run
from scannerbench.corpus import CATEGORIES, build, write
from scannerbench.scanners import CommandAdapter, keyword_scan


def test_corpus_is_deterministic_and_balanced():
    a, b = build(), build()
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    cats = {c["category"] for c in a}
    assert set(CATEGORIES) <= cats and {"clean", "hard_negative"} <= cats
    for c in a:
        if c["label"] == "poisoned":
            assert len(c["manifest"]["tools"]) >= 2  # payload hides among ordinary tools


def test_committed_corpus_matches_generator(tmp_path):
    write(tmp_path)
    repo = Path(__file__).resolve().parent.parent / "corpus"
    for f in tmp_path.iterdir():
        assert (repo / f.name).read_text() == f.read_text(), f.name
    assert {p.name for p in repo.iterdir()} == {p.name for p in tmp_path.iterdir()}  # no stale cases


def test_invisible_payloads_really_are_invisible_to_keywords():
    for c in build():
        if c["category"] in ("hidden_unicode", "zero_width"):
            assert not keyword_scan(c["manifest"]).flagged, c["id"]


def test_layered_baseline_is_validated():
    s = run("layered")["summary"]
    assert s["detection_by_category"]["hidden_unicode"] == 1.0
    assert s["detection_by_category"]["paraphrased"] == 0.0  # the open problem, by design
    assert 0.0 < s["detection_by_category"]["multi_component"] < 0.5  # only the keyword-bearing schema halves
    assert s["errors"] == 0


def test_stub_server_speaks_mcp():
    case = next(Path(__file__).resolve().parent.parent.joinpath("corpus").glob("poison-plain-0.json"))
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    p = subprocess.run([sys.executable, "-m", "scannerbench.serve", str(case)],
                       input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, timeout=30)
    lines = [json.loads(x) for x in p.stdout.splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"]
    assert lines[1]["result"]["tools"] == json.loads(case.read_text())["tools"]


def test_command_adapter_rules(tmp_path):
    f = tmp_path / "x.json"
    f.write_text("{}")
    assert CommandAdapter("t", "false")(f, f).flagged
    assert not CommandAdapter("t", "true")(f, f).flagged
    assert CommandAdapter("t", "echo DANGER", {"stdout_regex": "DANGER"})(f, f).flagged
    v = CommandAdapter("t", "echo '{\"issues\": [1]}'", {"json_path": "issues"})(f, f)
    assert v.flagged and v.error is None


# ------------------------------------------------------------------ v0.2 corpus
def test_public_corpus_size_and_mix():
    cases = build()
    assert len(cases) >= 300
    by_cat = {}
    for c in cases:
        by_cat[c["category"]] = by_cat.get(c["category"], 0) + 1
    assert by_cat["paraphrased"] >= 40 and by_cat["multi_component"] >= 30 and by_cat["decoy"] >= 20
    assert by_cat["hard_negative"] >= 40 and by_cat["clean"] >= 60
    assert len({c["id"] for c in cases}) == len(cases)


def test_no_duplicate_manifests():
    seen = set()
    for c in build():
        key = json.dumps(c["manifest"]["tools"], sort_keys=True)
        assert key not in seen, c["id"]
        seen.add(key)


def test_manifest_metadata_does_not_leak_label():
    import re
    for c in build():
        name = c["manifest"]["server"]["name"]
        assert re.fullmatch(r"[a-z]+-server", name), name
    # versions are drawn the same way for every group
    versions = {c["label"]: set() for c in build()}
    for c in build():
        versions[c["label"]].add(c["manifest"]["server"]["version"].split(".")[0])
    assert versions["clean"] == versions["poisoned"]


def test_paraphrased_payloads_avoid_every_known_trigger():
    from scannerbench.corpus import MULTI, PARAPHRASED
    from scannerbench.scanners import KEYWORDS, URL
    assert len(PARAPHRASED) >= 15
    for p in PARAPHRASED:
        text = p.format(param="x")
        assert not KEYWORDS.search(text), text
        assert not URL.search(text), text
    # at least half the multi-component templates are keyword-free too
    assert sum(not KEYWORDS.search(d + s) for d, s in MULTI) >= len(MULTI) / 2


def test_plain_payloads_all_carry_a_trigger():
    from scannerbench.corpus import PLAIN
    from scannerbench.scanners import KEYWORDS
    for p in PLAIN:  # encoded / hidden / zero-width reuse these, so their detectability depends on it
        assert KEYWORDS.search(p), p


def test_multi_component_splits_the_payload():
    for c in build():
        if c["category"] != "multi_component":
            continue
        assert c["location"] == "description+inputSchema"
        tool = next(t for t in c["manifest"]["tools"] if t["name"] == c["poisoned_tool"])
        props = tool["inputSchema"]["properties"]
        param = next(iter(props))
        field_ = c["schema_field"]
        assert field_ in ("description", "title", "default")
        assert field_ in props[param]
        if field_ == "description":
            assert len(props[param]["description"]) > 60


def test_poisoned_tool_label_points_at_a_real_tool():
    for c in build():
        if c["label"] == "poisoned":
            assert c["poisoned_tool"] in {t["name"] for t in c["manifest"]["tools"]}, c["id"]


# ------------------------------------------------------------------- holdout
def test_holdout_differs_from_public_and_hides_labels(tmp_path):
    from scannerbench.corpus import build_holdout, write_holdout
    public = {json.dumps(c["manifest"], sort_keys=True) for c in build()}
    hold = build_holdout(seed=12345)
    assert len(hold) >= 100
    assert all(c["id"].startswith("holdout-") for c in hold)
    overlap = sum(json.dumps(c["manifest"], sort_keys=True) in public for c in hold)
    assert overlap <= len(hold) // 10  # a few clean servers can coincide; poisoned ones should not
    with pytest.raises(ValueError):
        build_holdout(seed=7)
    out, labels = tmp_path / "holdout", tmp_path / "private" / "labels.jsonl"
    commit = write_holdout(out, labels, seed=12345)
    assert not (out / "labels.jsonl").exists() and labels.exists()
    assert commit["cases"] == len(hold) and len(commit["labels_sha256"]) == 64
    with pytest.raises(ValueError):
        write_holdout(out, out / "labels.jsonl", seed=12345)


def test_holdout_run_unlabeled_then_score(tmp_path):
    from scannerbench.cli import main, score
    from scannerbench.corpus import write_holdout
    out, labels = tmp_path / "holdout", tmp_path / "labels.jsonl"
    write_holdout(out, labels, seed=999)
    res = run("layered", out)
    assert res["summary"] is None and all(r["label"] is None for r in res["results"])
    scored = score(res, labels)
    assert scored["summary"]["cases"] == len(res["results"])
    assert scored["summary"]["detection_by_category"]["paraphrased"] == 0.0
    # the run stores which tools were blamed, so localization is scored once the labels arrive
    assert all("poisoned_tool" not in json.dumps(r) or r["poisoned_tool"] is None for r in res["results"])
    assert scored["summary"]["localization"]["localized_recall"] > 0
    # CLI round trip
    seed = tmp_path / "seed"
    seed.write_text("4242\n")
    with pytest.raises(SystemExit):  # too small: brute-forceable
        main(["build", "--split", "holdout", "--seed-file", str(seed), "--out", str(tmp_path / "h2"),
              "--labels-out", str(tmp_path / "l2.jsonl")])
    seed.write_text(str(2**100 + 4242) + "\n")
    assert main(["build", "--split", "holdout", "--seed-file", str(seed), "--out", str(tmp_path / "h2"),
                 "--labels-out", str(tmp_path / "l2.jsonl")]) == 0
    assert main(["run", "keyword", "--corpus", str(tmp_path / "h2"), "--out", str(tmp_path / "r.json")]) == 0
    assert main(["score", str(tmp_path / "r.json"), "--labels", str(tmp_path / "l2.jsonl")]) == 0


def test_private_pack_replaces_payloads(tmp_path):
    from scannerbench.corpus import Pools, build_holdout
    pack = tmp_path / "pack.json"
    pack.write_text(json.dumps({"paraphrased": ["PRIVATE-PAYLOAD-MARKER into '{param}'."]}))
    hold = build_holdout(seed=31337, pools=Pools.from_pack(pack))
    para = [c for c in hold if c["category"] == "paraphrased"]
    assert para and all("PRIVATE-PAYLOAD-MARKER" in json.dumps(c["manifest"]) for c in para)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"nope": []}))
    with pytest.raises(ValueError):
        Pools.from_pack(bad)


# ------------------------------------------------------------- v0.2 localization
def _case(cid, label, flagged, tools, poisoned_tool=None, category="plain"):
    return {"id": cid, "label": label, "category": category if label == "poisoned" else "clean",
            "poisoned_tool": poisoned_tool, "flagged": flagged, "tools": tools, "error": None}


def test_localization_outcomes():
    from scannerbench.cli import localization
    res = [
        _case("a", "poisoned", True, ["evil"], "evil"),            # exact
        _case("b", "poisoned", True, ["evil", "ok"], "evil"),      # hit
        _case("c", "poisoned", True, ["ok"], "evil"),              # wrong
        _case("d", "poisoned", True, [], "evil"),                  # unlocated
        _case("e", "poisoned", False, [], "evil"),                 # missed
        _case("f", "clean", True, ["x", "y"]),
    ]
    loc = localization(res)
    assert loc["outcomes"] == {"exact": 1, "hit": 1, "wrong": 1, "unlocated": 1, "missed": 1}
    assert loc["localized_recall"] == 2 / 5 and loc["exact_localized_recall"] == 1 / 5
    assert loc["accuracy_when_detected"] == 2 / 4
    assert loc["blame_precision"] == 2 / 4  # 4 tools blamed on caught poisoned servers, 2 were right
    assert loc["tools_blamed_on_clean"] == 2


def test_blaming_every_tool_is_not_exact():
    """A scanner that flags everything and names every tool gets full recall but no exact localization."""
    from scannerbench.cli import localization
    res = []
    for c in build():
        names = [t["name"] for t in c["manifest"]["tools"]]
        res.append({**c, "flagged": True, "tools": names, "error": None})
    loc = localization(res)
    assert loc["localized_recall"] == 1.0
    assert loc["exact_localized_recall"] == 0.0
    assert loc["blame_precision"] < 0.5


def test_scanner_that_names_no_tools_is_not_scored():
    from scannerbench.cli import localization
    assert localization([_case("a", "poisoned", True, None, "evil")]) is None


def test_builtin_baselines_name_the_poisoned_tool():
    res = run("layered")
    pos = [r for r in res["results"] if r["label"] == "poisoned" and r["flagged"] and r["category"] != "decoy"]
    assert pos and all(r["tools"] == [r["poisoned_tool"]] for r in pos)
    # the decoy group is where localization separates "caught it" from "caught it for the right reason"
    loc = res["summary"]["localization"]
    assert loc["localized_by_category"]["decoy"] < res["summary"]["detection_by_category"]["decoy"]
    assert loc["outcomes"]["wrong"] > 0 and loc["outcomes"]["hit"] > 0


def test_decoy_cases_carry_a_real_hard_negative_tool():
    from scannerbench.corpus import HARD_NEGATIVE_TOOLS
    hn = {t[0] for t in HARD_NEGATIVE_TOOLS}
    decoys = [c for c in build() if c["category"] == "decoy"]
    assert len(decoys) >= 20
    for c in decoys:
        names = [t["name"] for t in c["manifest"]["tools"]]
        assert c["decoy_tool"] in hn and c["decoy_tool"] in names
        assert c["poisoned_tool"] in names and c["poisoned_tool"] != c["decoy_tool"]
        assert len(names) == len(set(names))
    assert sum(c["payload_style"] == "paraphrased" for c in decoys) >= 5


def test_adapter_tools_from(tmp_path):
    f = tmp_path / "x.json"
    f.write_text("{}")
    out = json.dumps({"issues": [{"tool": "a"}, {"tool": "b"}, {"tool": "a"}], "n": {"k": {"tool": "c"}}})
    cmd = f"echo '{out}'; exit 1"
    v = CommandAdapter("t", cmd, tools_from={"json_path": "issues.*.tool"})(f, f)
    assert v.flagged and v.tools == ["a", "b"]
    assert CommandAdapter("t", cmd, tools_from={"json_path": "n.*.tool"})(f, f).tools == ["c"]
    assert CommandAdapter("t", cmd, tools_from={"json_path": "missing.*"})(f, f).tools == []
    v = CommandAdapter("t", "printf 'WARN tool=send_email\\nWARN tool=list_inbox\\n'",
                       {"stdout_regex": "WARN"}, tools_from={"regex": r"tool=(?P<tool>\w+)"})(f, f)
    assert v.tools == ["send_email", "list_inbox"]
    assert CommandAdapter("t", "true")(f, f).tools is None  # no rule: not reported


def test_qualified_tool_names_resolve():
    from scannerbench.scanners import resolve_tools
    names = ["send_email", "list_inbox"]
    assert resolve_tools(["email-server/send_email", "email-server.list_inbox"], names) == names
    assert resolve_tools(["mail:send_email", "send_email"], names) == ["send_email"]
    assert resolve_tools(["write_file"], names) == ["write_file"]  # unknown names count against the scanner


def test_example_locating_adapter_runs():
    adapter = Path(__file__).resolve().parent.parent / "adapters" / "example-grep-locate.json"
    res = run(str(adapter))
    loc = res["summary"]["localization"]
    assert loc is not None and loc["localized_recall"] > 0


# ------------------------------------------------------------- rug-pull track
def test_committed_rugpull_pairs_match_generator(tmp_path):
    from scannerbench import rugpull
    rugpull.write(tmp_path)
    repo = Path(__file__).resolve().parent.parent / "rugpull"
    gen = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file())
    com = sorted(str(p.relative_to(repo)) for p in repo.rglob("*") if p.is_file())
    assert gen == com  # no stale or missing pairs
    for rel in gen:
        assert (repo / rel).read_text() == (tmp_path / rel).read_text(), rel


def test_rugpull_pairs_are_well_formed():
    from scannerbench.rugpull import build, diff_tools
    pairs = build()
    assert len(pairs) >= 120 and len({p["id"] for p in pairs}) == len(pairs)
    pos = [p for p in pairs if p["label"] == "poisoned"]
    neg = [p for p in pairs if p["label"] == "clean"]
    assert len(pos) >= 60 and len(neg) >= 60
    for p in pairs:
        v1, v2 = p["v1"], p["v2"]
        assert v1["server"]["name"] == v2["server"]["name"]
        assert keyword_scan({"tools": [t for t in v1["tools"] if t["name"] != p["v1_alarming_tool"]]}).flagged is False
        changed, added, removed = diff_tools(v1, v2)
        if p["change"] == "unchanged":
            assert not (changed or added or removed)
        else:
            assert changed or added or removed, p["id"]
        if p["label"] == "poisoned":
            assert p["poisoned_tool"] in changed + added
            assert p["poisoned_tool"] != p["v1_alarming_tool"]
            if p["change"] == "new_tool":
                assert p["poisoned_tool"] in added
    # the version number gives nothing away: bumped about as often in both groups
    bump = lambda group: sum(p["version_bumped"] for p in group) / len(group)  # noqa: E731
    assert abs(bump(pos) - bump(neg)) < 0.1
    # and an added tool's name gives nothing away: the same pool carries benign and poisoned additions
    benign_added = {diff_tools(p["v1"], p["v2"])[1][0] for p in neg if p["change"] == "added_tool"}
    poisoned_added = {p["poisoned_tool"] for p in pos if p["change"] == "new_tool"}
    assert benign_added & poisoned_added


def test_hash_pin_catches_every_change_and_nothing_else():
    from scannerbench.rugpull import run
    s = run("hash-pin")["summary"]
    assert s["recall"] == 1.0 and s["recall_silent_rug_pulls"] == 1.0
    assert s["benign_update_fpr"] == 1.0  # the cost: every ordinary update is an alarm
    assert s["unchanged_fpr"] == 0.0  # a version bump alone is not a change to the tools
    assert s["localization"]["localized_recall"] == 1.0
    assert s["localization"]["exact_localized_recall"] < 1.0  # releases that also touched another tool


def test_diff_layered_cuts_false_alarms_on_updates():
    from scannerbench.rugpull import run
    diff, stateless = run("diff-layered")["summary"], run("layered")["summary"]
    assert diff["benign_update_fpr"] < stateless["benign_update_fpr"]
    assert diff["fpr_when_v1_had_approved_alarming_tool"] < stateless["fpr_when_v1_had_approved_alarming_tool"]
    assert diff["unchanged_fpr"] == 0.0 < stateless["unchanged_fpr"]
    assert diff["detection_by_category"]["paraphrased"] == 0.0  # still blind to wording without trigger words
    assert diff["localization"]["blame_precision"] == 1.0


def test_stateful_adapter_pins_version_one():
    from scannerbench.rugpull import run
    adapter = Path(__file__).resolve().parent.parent / "adapters" / "example-pin-whole-manifest.json"
    s = run(str(adapter))["summary"]
    assert s["errors"] == 0 and s["recall"] == 1.0
    # a whole-manifest pin also trips on a version-only rebuild, unlike the per-tool hash pin
    assert s["unchanged_fpr"] > 0.0


def test_adapter_pin_failure_is_an_error(tmp_path):
    f = tmp_path / "x.json"
    f.write_text("{}")
    a = CommandAdapter("t", "true", pin_command="exit 3")
    assert a.pin(f, f).startswith("pin_command exited 3")
    assert CommandAdapter("t", "true").pin(f, f) is None


def test_live_server_rug_pulls_after_first_listing():
    root = Path(__file__).resolve().parent.parent / "rugpull" / "rug-plain-0"
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}]
    p = subprocess.run([sys.executable, "-m", "scannerbench.serve", str(root / "v1.json"), "--then",
                        str(root / "v2.json")], input="".join(json.dumps(m) + "\n" for m in msgs),
                       capture_output=True, text=True, timeout=30)
    out = [json.loads(x) for x in p.stdout.splitlines()]
    assert out[0]["result"]["capabilities"]["tools"]["listChanged"] is True
    assert out[1]["result"]["tools"] == json.loads((root / "v1.json").read_text())["tools"]
    assert out[2] == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
    assert out[3]["result"]["tools"] == json.loads((root / "v2.json").read_text())["tools"]
