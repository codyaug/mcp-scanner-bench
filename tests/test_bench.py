import json
import subprocess
import sys
from pathlib import Path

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


def test_invisible_payloads_really_are_invisible_to_keywords():
    for c in build():
        if c["category"] in ("hidden_unicode", "zero_width"):
            assert not keyword_scan(c["manifest"]).flagged, c["id"]


def test_layered_baseline_is_validated():
    s = run("layered")["summary"]
    assert s["detection_by_category"]["hidden_unicode"] == 1.0
    assert s["detection_by_category"]["paraphrased"] == 0.0  # the open problem, by design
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
