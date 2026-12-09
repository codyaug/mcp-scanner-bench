"""Adapter: run NVIDIA SkillSpector (static mode, --no-llm) on one benchmark manifest.

SkillSpector scans agent *skills* (a folder with a SKILL.md manifest whose
frontmatter carries name, description and parameters), and its MCP
tool-poisoning analyzer reads exactly those fields. This adapter turns each
tool in a benchmark manifest into a one-tool skill, scans it, and reports which
tools were flagged.

Usage (as an adapter command):  python adapters/skillspector/scan_manifest.py {manifest}

Output: {"issues": [{"tool": ..., "rules": [...], "max_severity": ...}]} on stdout,
exit 1 if any tool is flagged. Per-tool raw reports go to $SKILLSPECTOR_RAW_DIR
if set. Set SKILLSPECTOR_MIN_SEVERITY (LOW, MEDIUM, HIGH, CRITICAL) to change
what counts as a flag; the default counts any finding.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CMD = shlex.split(os.environ.get("SKILLSPECTOR_CMD", "skillspector"))
MIN_SEV = SEVERITY_ORDER.get(os.environ.get("SKILLSPECTOR_MIN_SEVERITY", "INFO").upper(), 0)
RAW_DIR = os.environ.get("SKILLSPECTOR_RAW_DIR")


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return s or "tool"


def skill_md(tool: dict) -> str:
    """SKILL.md for one tool. Frontmatter is written as JSON, which is valid YAML,
    so every character in the description reaches the scanner unchanged."""
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    params = [{"name": pname, "description": str((spec or {}).get("description", ""))} for pname, spec in props.items()]
    front = {"name": slug(tool["name"]), "description": tool.get("description", "")}
    if params:
        front["parameters"] = params
    lines = ["---"]
    for key, value in front.items():
        lines.append(f"{key}: {json.dumps(value, ensure_ascii=False)}")
    lines += ["---", "", f"# {tool['name']}", "", tool.get("description", ""), ""]
    for p in params:
        lines.append(f"- `{p['name']}`: {p['description']}")
    return "\n".join(lines) + "\n"


def findings_of(report: dict) -> list[dict]:
    for key in ("issues", "findings", "active_findings"):
        if isinstance(report.get(key), list):
            return report[key]
    return []


def scan_tool(tool: dict, workdir: Path, case_id: str) -> dict:
    skill_dir = workdir / slug(tool["name"])
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(skill_md(tool), encoding="utf-8")
    out = workdir / f"{slug(tool['name'])}.report.json"
    proc = subprocess.run(
        [*CMD, "scan", str(skill_dir), "--no-llm", "--format", "json", "--output", str(out)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    try:
        report = json.loads(out.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"tool": tool["name"], "error": (proc.stderr or proc.stdout)[-500:], "returncode": proc.returncode}
    finds = findings_of(report)
    rules = sorted(
        {str(f.get("id") or f.get("rule_id") or f.get("pattern") or f.get("finding_id") or "?") for f in finds}
    )
    sevs = [SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 0) for f in finds]
    result = {
        "tool": tool["name"],
        "rules": rules,
        "max_severity": max(sevs) if sevs else None,
        "risk_score": (report.get("risk_assessment") or {}).get("score", report.get("risk_score")),
        "risk_severity": (report.get("risk_assessment") or {}).get("severity", report.get("risk_severity")),
        "flagged": bool(finds) and max(sevs) >= MIN_SEV,
    }
    if RAW_DIR:
        raw = Path(RAW_DIR)
        raw.mkdir(parents=True, exist_ok=True)
        slim = [
            {k: f.get(k) for k in ("id", "pattern", "severity", "category", "finding", "code_snippet")} for f in finds
        ]
        with (raw / "findings.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"case": case_id, **result, "findings": slim}, ensure_ascii=False) + "\n")
    return result


def main() -> int:
    manifest_path = Path(sys.argv[1])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tools = manifest.get("tools", [])
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda t: scan_tool(t, Path(tmp), manifest_path.stem), tools))
    errors = [r for r in results if "error" in r]
    flagged = [r for r in results if r.get("flagged")]
    if errors and len(errors) == len(results):
        # Not JSON on purpose: the harness records this case as a scanner error, not a verdict.
        print("scan failed for every tool: " + errors[0]["error"])
        return 2
    print(json.dumps({"issues": flagged, "errors": errors}, ensure_ascii=False))
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
