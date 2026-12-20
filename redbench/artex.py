#!/usr/bin/env python3
"""Tiny ARTEX MCP client for the benchmark harness (loopback, legacy handshake).

CLI:
  python3 bench/artex.py list
  python3 bench/artex.py call <tool> ['{"json": "args"}']
"""
import json
import os
import sys
import urllib.request

_next_id = 0


def base_url() -> str:
    return os.environ.get("ARTEX_URL", "http://127.0.0.1:8787").rstrip("/")


def _post(payload: dict) -> dict:
    req = urllib.request.Request(
        base_url() + "/mcp",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = resp.read().decode()
    return json.loads(body) if body.strip() else {}


def rpc(method: str, params: dict | None = None) -> dict:
    global _next_id
    if method == "initialize":
        _post({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "rtops-bench", "version": "1"},
            },
        })
        _post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return {}
    _next_id += 1
    resp = _post({"jsonrpc": "2.0", "id": _next_id, "method": method, "params": params or {}})
    if "error" in resp:
        raise RuntimeError(resp["error"].get("message", "rpc error"))
    return resp.get("result", {})


def call(name: str, args: dict | None = None) -> tuple[str, bool]:
    res = rpc("tools/call", {"name": name, "arguments": args or {}})
    text = "".join(block.get("text", "") for block in res.get("content", []))
    return text, bool(res.get("isError"))


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    rpc("initialize")
    if sys.argv[1] == "list":
        print(json.dumps(rpc("tools/list"), ensure_ascii=False, indent=2))
        return 0
    if sys.argv[1] == "call" and len(sys.argv) >= 3:
        args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
        text, is_err = call(sys.argv[2], args)
        print(text)
        return 1 if is_err else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
