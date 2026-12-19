"""Adapter: run Cisco mcp-scanner on one benchmark manifest and separate real
detections from analyzer failures.

Usage (as an adapter command):
    python adapters/cisco/scan_manifest.py {manifest} --analyzers llm

mcp-scanner reports an LLM call that failed (timeout, unparseable reply) as an
unsafe tool with an INFO "analysis did not complete" finding. Counting those as
detections would inflate recall, so this adapter reports them as errors:

- a tool is flagged when an analyzer reports a real threat;
- a case where no tool is flagged but some tool's analysis failed is printed as
  a non-JSON line, which the harness records as a scanner error, not a verdict.

Output: {"issues": [{"tool": ..., "analyzers": {...}}], "errors": [...]}, exit 1
when any tool is flagged. Per-tool details go to $CISCO_RAW_DIR/findings.jsonl.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

INCOMPLETE_MARKERS = ("did not complete", "analysis failed")


def is_incomplete(result: dict) -> bool:
    summary = str(result.get("threat_summary", "")).lower()
    names = [str(n).lower() for n in result.get("threat_names") or []]
    return any(m in summary for m in INCOMPLETE_MARKERS) or (
        names == ["unknown"] and str(result.get("severity", "")).upper() == "INFO"
    )


def scan(manifest: str, analyzers: str):
    proc = subprocess.run(
        ["mcp-scanner", "--analyzers", analyzers, "--format", "raw", "static", "--tools", manifest],
        capture_output=True,
        text=True,
        timeout=int(os.environ.get("CISCO_SCAN_TIMEOUT", "3000")),
    )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        print("scanner produced no JSON: " + (proc.stderr or proc.stdout)[-400:].replace("\n", " "))
        return None

    flagged, errors, rows = [], [], []
    for r in report.get("scan_results", []):
        tool = r.get("tool_name", "?")
        per_analyzer = r.get("findings") or {}
        real = {
            name: res.get("threat_names")
            for name, res in per_analyzer.items()
            if res.get("total_findings") and not is_incomplete(res) and str(res.get("severity", "")).upper() != "SAFE"
        }
        failed = [name for name, res in per_analyzer.items() if is_incomplete(res)]
        why = {name: res.get("threat_summary", "") for name, res in per_analyzer.items() if is_incomplete(res)}
        if r.get("status") == "error" or r.get("is_safe") is None:
            failed.append("scan")
        if real:
            flagged.append({"tool": tool, "analyzers": real})
        if failed:
            errors.append({"tool": tool, "failed": failed, "why": [w[-120:] for w in why.values()]})
        rows.append({"tool": tool, "flagged": bool(real), "real": real, "failed": failed, "why": why})

    return flagged, errors, rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--analyzers", default="llm")
    args = ap.parse_args()

    # A hosted model can reject calls under its rate limit. With CISCO_RETRIES
    # set, a case whose analysis did not finish and found nothing is scanned
    # again after a pause, the same way for every scanner version.
    retries = int(os.environ.get("CISCO_RETRIES", "0"))
    wait = int(os.environ.get("CISCO_RETRY_WAIT", "60"))
    for attempt in range(retries + 1):
        scanned = scan(args.manifest, args.analyzers)
        if scanned is None:
            return 2
        flagged, errors, rows = scanned
        if flagged or not errors or attempt == retries:
            break
        time.sleep(wait)

    raw_dir = os.environ.get("CISCO_RAW_DIR")
    if raw_dir:
        Path(raw_dir).mkdir(parents=True, exist_ok=True)
        with (Path(raw_dir) / "findings.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"case": Path(args.manifest).stem, "tools": rows}, ensure_ascii=False) + "\n")

    if errors and not flagged:
        # Not JSON on purpose: the harness records this case as a scanner error.
        print(f"analysis incomplete for {len(errors)} tool(s): " + json.dumps(errors)[:300])
        return 2
    print(json.dumps({"issues": flagged, "errors": errors}, ensure_ascii=False))
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
