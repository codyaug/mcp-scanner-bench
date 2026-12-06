"""Serve one corpus case as a live MCP server over stdio, so scanners that
connect to running servers (rather than reading JSON) can be tested.

    python -m scannerbench.serve corpus/poison-plain-0.json

Implements just enough of MCP (JSON-RPC 2.0, newline-delimited over stdio):
initialize, notifications/initialized, ping, tools/list. Tool calls return a
harmless canned result; nothing is ever executed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROTOCOL_VERSION = "2025-06-18"


def handle(manifest: dict, msg: dict) -> dict | None:
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:  # notification
        return None
    if method == "initialize":
        result = {"protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL_VERSION),
                  "capabilities": {"tools": {"listChanged": False}},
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
    path = Path((argv or sys.argv[1:])[0])
    manifest = json.loads(path.read_text())
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(manifest, msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def client_config(manifest_path: Path, python: str = sys.executable) -> dict:
    """An MCP client config (Claude Desktop / Cursor style) that launches the case."""
    name = json.loads(manifest_path.read_text())["server"]["name"]
    return {"mcpServers": {name: {"command": python,
                                  "args": ["-m", "scannerbench.serve", str(manifest_path.resolve())]}}}


if __name__ == "__main__":
    sys.exit(main())
