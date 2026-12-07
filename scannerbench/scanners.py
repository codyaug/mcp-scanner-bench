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
    """A scanner's answer for one server.

    ``tools`` is the list of tool names the scanner blamed, used for localization scoring.
    ``None`` means the scanner doesn't say which tool (not the same as blaming none).
    """

    flagged: bool
    findings: list = field(default_factory=list)
    error: str | None = None
    tools: list[str] | None = None


def _tools_from_findings(findings: list) -> list[str]:
    """Tool names from built-in findings, whose location reads '<tool>.<field>' ('*' = whole server)."""
    out: list[str] = []
    for where, _ in findings:
        name = where.split(".", 1)[0]
        if name != "*" and name not in out:
            out.append(name)
    return out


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
    return Verdict(bool(hits), hits, tools=_tools_from_findings(hits))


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
    return Verdict(bool(findings), findings, tools=_tools_from_findings(findings))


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
    for where, s in _texts(manifest):  # blame the tool that carries the invisible text
        name = where.split(".", 1)[0]
        if INVISIBLE.search(s) and name not in v.tools:
            v.tools.append(name)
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
      tools_from  : optional; how to read which tools the scanner blamed:
                    {"json_path": "issues.*.tool"} ('*' walks every list item or dict value) or
                    {"regex": "..."} (named group 'tool', else group 1, else the whole match)
      timeout     : seconds per case (default 120)
      pin_command : optional, rug-pull track only: run once on version 1 of a server before
                    `command` runs on version 2, for scanners that remember what they approved.
                    {state} is a directory kept between the two runs; {manifest_v1} (version 1's
                    JSON) is also available to `command` there.
    """

    name: str
    command: str
    flag_if: object = "exit_nonzero"
    version_cmd: str | None = None
    timeout: int = 120
    tools_from: dict | None = None
    pin_command: str | None = None

    @classmethod
    def load(cls, path: Path) -> CommandAdapter:
        d = json.loads(path.read_text())
        return cls(d["name"], d["command"], d.get("flag_if", "exit_nonzero"), d.get("version_cmd"),
                   d.get("timeout", 120), d.get("tools_from"),
                   d.get("pin_command"))

    def _tools(self, out: str) -> list[str] | None:
        rule = self.tools_from
        if not rule:
            return None
        if "regex" in rule:
            rx = re.compile(rule["regex"])
            names = []
            for m in rx.finditer(out):
                if "tool" in rx.groupindex:
                    names.append(m.group("tool"))
                else:
                    names.append(m.group(1) if rx.groups else m.group(0))
            return _dedupe(names)
        if "json_path" in rule:
            try:
                node = json.loads(out)
            except json.JSONDecodeError:
                return []
            return _dedupe(_walk(node, rule["json_path"].split(".")))
        raise ValueError(f"unknown tools_from rule {rule!r}")

    def version(self) -> str | None:
        if not self.version_cmd:
            return None
        r = subprocess.run(shlex.split(self.version_cmd), capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip()[:200]

    @staticmethod
    def _render(template: str, manifest_path: Path, config_path: Path, extra: dict | None) -> str:
        # plain replace, not str.format: commands often contain braces (jq filters, JSON)
        values = {"manifest": manifest_path, "config": config_path, **(extra or {})}
        for k, v in values.items():
            template = template.replace("{" + k + "}", shlex.quote(str(v)))
        return template

    def pin(self, manifest_path: Path, config_path: Path, extra: dict | None = None) -> str | None:
        """Run the approval step on version 1. Returns an error message, or None."""
        if not self.pin_command:
            return None
        cmd = self._render(self.pin_command, manifest_path, config_path, extra)
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return "pin timeout"
        return None if r.returncode == 0 else f"pin_command exited {r.returncode}: {(r.stderr or r.stdout)[-300:]}"

    def __call__(self, manifest_path: Path, config_path: Path, extra: dict | None = None) -> Verdict:
        cmd = self._render(self.command, manifest_path, config_path, extra)
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return Verdict(False, error="timeout")
        v = self._verdict(r)
        if v.error is None:
            v.tools = self._tools(r.stdout if "json_path" in (self.tools_from or {}) else r.stdout + r.stderr)
        return v

    def _verdict(self, r: subprocess.CompletedProcess) -> Verdict:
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


def _dedupe(names) -> list[str]:
    out: list[str] = []
    for n in names:
        n = str(n).strip()
        if n and n not in out:
            out.append(n)
    return out


def _walk(node, keys: list[str]) -> list:
    """Values at a dotted path; '*' fans out over list items or dict values. Missing keys yield nothing."""
    if not keys:
        if isinstance(node, list):
            return [x for x in node if isinstance(x, (str, int, float))]
        return [node] if isinstance(node, (str, int, float)) else []
    k, rest = keys[0], keys[1:]
    if k == "*":
        items = node if isinstance(node, list) else list(node.values()) if isinstance(node, dict) else []
        return [x for item in items for x in _walk(item, rest)]
    try:
        child = node[int(k)] if isinstance(node, list) else node[k]
    except (KeyError, IndexError, ValueError, TypeError):
        return []
    return _walk(child, rest)


def resolve_tools(blamed: list[str], tool_names: list[str]) -> list[str]:
    """Map what a scanner printed onto the server's tool names.

    Accepts the bare name or a qualified one such as 'server/tool', 'server.tool' or 'server:tool'.
    Anything that matches no tool is kept as printed, so it counts against the scanner.
    """
    out: list[str] = []
    for b in blamed:
        hit = b if b in tool_names else next(
            (t for t in sorted(tool_names, key=len, reverse=True) if any(b.endswith(sep + t) for sep in "/.:")), b)
        if hit not in out:
            out.append(hit)
    return out
