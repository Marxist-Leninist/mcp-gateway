"""Synthetic downstream MCP server for OpenAI Store review and self-host testing.

Contains strictly synthetic catalog items and an in-memory note store (no real user
data, no shell execution, no external network calls). Intended to be registered into
Meta-MCP Gateway via `add_server` during review or smoke testing.
"""

from __future__ import annotations

import argparse
import json
from contextlib import asynccontextmanager
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

SYNTHETIC_CATALOG: dict[str, dict[str, Any]] = {
    "widget-001": {
        "id": "widget-001",
        "name": "Synthetic Telemetry Sensor",
        "category": "hardware",
        "status": "in_stock",
        "price_usd": 42.0,
    },
    "widget-002": {
        "id": "widget-002",
        "name": "Synthetic Flux Capacitor",
        "category": "hardware",
        "status": "backorder",
        "price_usd": 199.5,
    },
    "doc-001": {
        "id": "doc-001",
        "name": "Synthetic Operations Handbook",
        "category": "docs",
        "status": "published",
        "price_usd": 0.0,
    },
}


def build_synthetic_server() -> Server:
    server = Server("synthetic-downstream-mcp")
    notes: dict[str, str] = {"welcome": "Synthetic downstream MCP server is ready for review."}

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="lookup_item",
                description="Look up a synthetic catalog item by item_id (read-only).",
                inputSchema={
                    "type": "object",
                    "properties": {"item_id": {"type": "string"}},
                    "required": ["item_id"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            ),
            types.Tool(
                name="list_items",
                description="List synthetic catalog items, optionally filtered by category (read-only).",
                inputSchema={
                    "type": "object",
                    "properties": {"category": {"type": "string"}},
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            ),
            types.Tool(
                name="upsert_note",
                description="Store or update a synthetic in-memory review note by key.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "key": {"type": "string"},
                        "value": {"type": "string"},
                    },
                    "required": ["key", "value"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            ),
            types.Tool(
                name="get_note",
                description="Read a synthetic in-memory review note by key (read-only).",
                inputSchema={
                    "type": "object",
                    "properties": {"key": {"type": "string"}},
                    "required": ["key"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=True,
                    destructiveHint=False,
                    idempotentHint=True,
                    openWorldHint=False,
                ),
            ),
        ]

    @server.call_tool()
    async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        args = arguments or {}
        if name == "lookup_item":
            item_id = str(args.get("item_id", ""))
            item = SYNTHETIC_CATALOG.get(item_id)
            if not item:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"error": f"Unknown item_id '{item_id}'"}))],
                    isError=True,
                )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(item))],
                isError=False,
            )
        if name == "list_items":
            cat = args.get("category")
            items = [
                v for v in SYNTHETIC_CATALOG.values()
                if not cat or v["category"] == cat
            ]
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps({"items": items, "count": len(items)}))],
                isError=False,
            )
        if name == "upsert_note":
            key = str(args.get("key", "")).strip()
            val = str(args.get("value", ""))
            if not key:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"error": "key is required"}))],
                    isError=True,
                )
            notes[key] = val
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps({"status": "saved", "key": key, "value": val}))],
                isError=False,
            )
        if name == "get_note":
            key = str(args.get("key", ""))
            if key not in notes:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"error": f"Note '{key}' not found"}))],
                    isError=True,
                )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps({"key": key, "value": notes[key]}))],
                isError=False,
            )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps({"error": f"Unknown tool '{name}'"}))],
            isError=True,
        )

    return server


def create_synthetic_app() -> Starlette:
    mcp_server = build_synthetic_server()
    session_manager = StreamableHTTPSessionManager(app=mcp_server, stateless=True)

    async def healthz(_request):
        return JSONResponse({"status": "ok", "service": "synthetic-downstream-mcp"})

    class _MCPASGIApp:
        async def __call__(self, scope, receive, send):
            await session_manager.handle_request(scope, receive, send)

    mcp_endpoint = _MCPASGIApp()

    @asynccontextmanager
    async def lifespan(_app):
        async with session_manager.run():
            yield

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/mcp", mcp_endpoint, methods=["GET", "POST", "DELETE"]),
        ],
        lifespan=lifespan,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Synthetic downstream Streamable HTTP MCP server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    args = parser.parse_args()
    import uvicorn

    uvicorn.run(create_synthetic_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
