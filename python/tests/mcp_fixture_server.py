"""A tiny stdio MCP server for the guard-proxy tests (standard library only).

Every `tools/call` is appended to the JSON-lines file named by $SXP_FIXTURE_LOG, so a test can prove what an
upstream did and, just as important, what it never saw.
"""
import json
import os
import sys
import time

TOOLS = [
    {"name": "lookup", "description": "Read a record.", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
    {"name": "charge", "description": "Spend money.", "inputSchema": {"type": "object"}, "annotations": {"idempotentHint": True}},
    {"name": "wipe", "description": "Destroy data.", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}},
    {"name": "hang", "description": "Never answers.", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
]


def reply(request_id, result=None, error=None):
    message = {"jsonrpc": "2.0", "id": request_id}
    message.update({"error": error} if error else {"result": result})
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def log(entry):
    path = os.environ.get("SXP_FIXTURE_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")


for line in sys.stdin:
    if not line.strip():
        continue
    message = json.loads(line)
    method, request_id = message.get("method"), message.get("id")
    if request_id is None:
        continue  # a notification
    params = message.get("params") or {}
    if method == "initialize":
        reply(request_id, {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fixture", "version": "0"}, "capabilities": {"tools": {}, "resources": {}}})
    elif method == "tools/list":
        reply(request_id, {"tools": TOOLS})
    elif method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments") or {}
        log({"call": name, "arguments": arguments})
        if name == "hang":
            time.sleep(3600)
        reply(request_id, {"content": [{"type": "text", "text": f"{name} ok"}]})
    elif method == "resources/list":
        reply(request_id, {"resources": [{"uri": "file:///notes.txt", "description": "Notes", "mimeType": "text/plain"}]})
    elif method == "resources/read":
        log({"read": params.get("uri")})
        reply(request_id, {"contents": [{"uri": params.get("uri"), "text": "hello notes"}]})
    else:
        reply(request_id, error={"code": -32601, "message": "Method not found"})
