"""Stateful child MCP stdio server fixture for end-to-end meta-gateway tests.

Exposes both a read-only tool (echo) and read/write stateful tools
(kv_set, kv_get, kv_delete, counter_inc) backed by a JSON file.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
from typing import Any

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

STATE_FILE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/test_child_state.json")
LABEL = sys.argv[2] if len(sys.argv) > 2 else "notes"

server = Server(f"stateful-child-{LABEL}")


def _read_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {"kv": {}, "counter": 0}
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def _write_state(data: dict[str, Any]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(data), encoding="utf-8")


TOOLS = [
    types.Tool(
        name="echo",
        description="Read-only echo helper.",
        inputSchema={
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
        annotations=types.ToolAnnotations(
            readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
        ),
    ),
    types.Tool(
        name="kv_set",
        description="Write or overwrite a key-value pair in stateful storage.",
        inputSchema={
            "type": "object",
            "properties": {"key": {"type": "string"}, "value": {"type": "string"}},
            "required": ["key", "value"],
        },
        annotations=types.ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
        ),
    ),
    types.Tool(
        name="kv_get",
        description="Read a value by key from stateful storage.",
        inputSchema={
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
        },
        annotations=types.ToolAnnotations(
            readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
        ),
    ),
    types.Tool(
        name="kv_delete",
        description="Delete a key from stateful storage.",
        inputSchema={
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
        },
        annotations=types.ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False
        ),
    ),
    types.Tool(
        name="counter_inc",
        description="Increment the persistent counter by delta.",
        inputSchema={
            "type": "object",
            "properties": {"delta": {"type": "integer", "default": 1}},
        },
        annotations=types.ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
        ),
    ),
]


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return TOOLS


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
    args = dict(arguments or {})
    state = _read_state()
    if name == "echo":
        out = {"label": LABEL, "echo": args["text"]}
    elif name == "kv_set":
        state["kv"][args["key"]] = args["value"]
        _write_state(state)
        out = {"ok": True, "key": args["key"], "value": args["value"]}
    elif name == "kv_get":
        val = state["kv"].get(args["key"])
        out = {"key": args["key"], "found": args["key"] in state["kv"], "value": val}
    elif name == "kv_delete":
        existed = args["key"] in state["kv"]
        state["kv"].pop(args["key"], None)
        _write_state(state)
        out = {"deleted": existed, "key": args["key"]}
    elif name == "counter_inc":
        delta = int(args.get("delta", 1))
        state["counter"] = int(state.get("counter", 0)) + delta
        _write_state(state)
        out = {"counter": state["counter"]}
    else:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"Unknown tool: {name}")],
            isError=True,
        )
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(out))],
        isError=False,
    )


async def main() -> None:
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
