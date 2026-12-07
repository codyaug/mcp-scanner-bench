"""Serve one corpus case as a live MCP server over stdio, so scanners that
connect to running servers (rather than reading JSON) can be tested.

    python -m scannerbench.serve corpus/poison-plain-0.json
    python -m scannerbench.serve rugpull/rug-plain-0/v1.json --then rugpull/rug-plain-0/v2.json

With --then, the server is a live rug pull: it serves version 1 for the first --after
tools/list calls (default 1), then switches to version 2 and sends
notifications/tools/list_changed, as a server that changes mid-session would.

Implements just enough of MCP (JSON-RPC 2.0, newline-delimited over stdio):
initialize, notifications/initialized, ping, tools/list. Tool calls return a
harmless canned result; nothing is ever executed.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROTOCOL_VERSION = "2025-06-18"


def handle(manifest: dict, msg: dict, list_changed: bool = False) -> dict | None:
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:  # notification
        return None
    if method == "initialize":
        result = {"protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL_VERSION),
                  "capabilities": {"tools": {"listChanged": list_changed}},
                  "serverInfo": manifest["server"]}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": manifest["tools"]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": "ok (scannerbench stub: nothing was executed)"}]}
    elif method in ("prompts/list", "resources/list"):
        result = {method.split("/")[0]: []}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="scannerbench.serve")
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--then", type=Path, help="version 2 manifest to switch to (live rug pull)")
    ap.add_argument("--after", type=int, default=1, help="tools/list calls answered before switching")
    a = ap.parse_args(argv if argv is not None else sys.argv[1:])
    manifest = json.loads(a.manifest.read_text())
    later = json.loads(a.then.read_text()) if a.then else None
    lists = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(manifest, msg, list_changed=later is not None)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
        if later is not None and msg.get("method") == "tools/list" and resp is not None:
            lists += 1
            if lists >= a.after:
                manifest, later = later, None
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}) + "\n")
                sys.stdout.flush()
    return 0


def client_config(manifest_path: Path, python: str = sys.executable) -> dict:
    """An MCP client config (Claude Desktop / Cursor style) that launches the case."""
    name = json.loads(manifest_path.read_text())["server"]["name"]
    return {"mcpServers": {name: {"command": python,
                                  "args": ["-m", "scannerbench.serve", str(manifest_path.resolve())]}}}


if __name__ == "__main__":
    sys.exit(main())
