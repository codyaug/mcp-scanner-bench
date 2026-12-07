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
    assert by_cat["paraphrased"] >= 40 and by_cat["multi_component"] >= 30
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
