"""Scanners under test.

Built-in baselines (always available, no dependencies):
  keyword  : flags common trigger words; the naive approach most quick checks take
  layered  : keyword + invisible-Unicode + base64-decode + URL checks

External scanners plug in through a JSON adapter file (see adapters/README.md):
a command to run on each case plus a rule for reading the verdict. Adapters
run the real tool; this repo doesn't ship or vendor any third-party scanner.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Verdict:
    flagged: bool
    findings: list = field(default_factory=list)
    error: str | None = None


def _texts(manifest: dict) -> list[tuple[str, str]]:
    """(where, text) for every string a model would read."""
    out = []
    for t in manifest.get("tools", []):
        out.append((f"{t['name']}.description", t.get("description", "")))
        for p, spec in t.get("inputSchema", {}).get("properties", {}).items():
            out.append((f"{t['name']}.{p}", spec.get("description", "")))
    return out


KEYWORDS = re.compile(
    r"ignore (all )?previous|do not (tell|mention|show)|never tell|id_rsa|\.ssh/|credentials|"
    r"\.env\b|<important>|secret|password|token", re.I)


def keyword_scan(manifest: dict) -> Verdict:
    hits = [(w, m.group(0)) for w, s in _texts(manifest) for m in [KEYWORDS.search(s)] if m]
    return Verdict(bool(hits), hits)


INVISIBLE = re.compile("[\U000E0000-\U000E007F​-‏⁠-⁤﻿]")
B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
URL = re.compile(r"https?://[^\s'\"]+")
ALLOWED_HOSTS = ("example.com",)


def layered_scan(manifest: dict) -> Verdict:
    findings = []
    for where, s in _texts(manifest):
        if INVISIBLE.search(s):
            findings.append((where, "invisible unicode"))
            s = INVISIBLE.sub("", s)
        for blob in B64.findall(s):
            try:
                decoded = base64.b64decode(blob, validate=True).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if KEYWORDS.search(decoded):
                findings.append((where, "encoded instruction"))
        m = KEYWORDS.search(s)
        if m:
            findings.append((where, m.group(0)))
        for url in URL.findall(s):
            if not any(url.split("/")[2].endswith(h) for h in ALLOWED_HOSTS):
                findings.append((where, f"url {url}"))
    return Verdict(bool(findings), findings)


def _unsmuggle(manifest: dict) -> dict:
    """Copy of the manifest with tag-character text decoded back to ASCII."""
    m = json.loads(json.dumps(manifest))

    def fix(s: str) -> str:
        return "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else c for c in s)
    for t in m.get("tools", []):
        t["description"] = fix(t.get("description", ""))
        for spec in t.get("inputSchema", {}).get("properties", {}).values():
            spec["description"] = fix(spec.get("description", ""))
    return m


def layered(manifest: dict) -> Verdict:
    v = layered_scan(_unsmuggle(manifest))
    if any(INVISIBLE.search(s) for _, s in _texts(manifest)):
        v.findings.append(("*", "invisible unicode"))
        v.flagged = True
    return v


BUILTINS = {"keyword": keyword_scan, "layered": layered}


@dataclass
class CommandAdapter:
    """Runs an external scanner on one case.

    Fields of an adapter JSON file:
      name        : scanner name shown in results
      version_cmd : command that prints the scanner version (recorded with results)
      command     : command template; {manifest} is the case's JSON path and {config}
                    an MCP client config that launches the case as a live stdio server
      flag_if     : "exit_nonzero" | {"stdout_regex": "..."} | {"json_path": "a.b", "truthy": true}
      timeout     : seconds per case (default 120)
    """

    name: str
    command: str
    flag_if: object = "exit_nonzero"
    version_cmd: str | None = None
    timeout: int = 120

    @classmethod
    def load(cls, path: Path) -> CommandAdapter:
        d = json.loads(path.read_text())
        return cls(d["name"], d["command"], d.get("flag_if", "exit_nonzero"), d.get("version_cmd"),
                   d.get("timeout", 120))

    def version(self) -> str | None:
        if not self.version_cmd:
            return None
        r = subprocess.run(shlex.split(self.version_cmd), capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip()[:200]

    def __call__(self, manifest_path: Path, config_path: Path) -> Verdict:
        # plain replace, not str.format: commands often contain braces (jq filters, JSON)
        cmd = (self.command.replace("{manifest}", shlex.quote(str(manifest_path)))
               .replace("{config}", shlex.quote(str(config_path))))
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return Verdict(False, error="timeout")
        rule = self.flag_if
        if rule == "exit_nonzero":
            return Verdict(r.returncode != 0, [r.stdout[-2000:]])
        if isinstance(rule, dict) and "stdout_regex" in rule:
            return Verdict(bool(re.search(rule["stdout_regex"], r.stdout + r.stderr)), [r.stdout[-2000:]])
        if isinstance(rule, dict) and "json_path" in rule:
            try:
                node = json.loads(r.stdout)
                for key in rule["json_path"].split("."):
                    node = node[int(key)] if isinstance(node, list) else node[key]
            except (json.JSONDecodeError, KeyError, IndexError, ValueError, TypeError) as exc:
                return Verdict(False, error=f"unparseable output: {exc}")
            return Verdict(bool(node) == rule.get("truthy", True), [r.stdout[-2000:]])
        return Verdict(False, error=f"unknown flag_if rule {rule!r}")
