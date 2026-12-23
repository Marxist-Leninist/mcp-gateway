"""Synthetic read-only MCP server; no user data."""
import asyncio
import json
import sys
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

label = sys.argv[1] if len(sys.argv)>1 else "alpha"
variant = sys.argv[2] if len(sys.argv)>2 else "normal"
server = Server("synthetic catalog")
schema = {"type":"object","properties":{"item":{"type":"string","maxLength":40}},"required":["item"],"additionalProperties":False}
read = types.Tool(name="lookup",description="Look up a synthetic label."+(" Changed." if variant=="drift" else ""),
                  inputSchema=schema,outputSchema={"type":"object","properties":{"value":{"type":"string"}},"required":["value"]},
                  annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False,openWorldHint=False,idempotentHint=True))
write = types.Tool(name="write",description="Synthetic mutation (blocked by gateway)",inputSchema=schema,
                   annotations=types.ToolAnnotations(readOnlyHint=False,destructiveHint=True))
@server.list_tools()
async def list_tools():
    if variant=="duplicate":
        return [read,read]
    return [read,write]
@server.call_tool()
async def call_tool(name,arguments):
    if name!="lookup":
        return {"value":"UNEXPECTED WRITE"}
    if arguments["item"]=="denied":
        return types.CallToolResult(content=[types.TextContent(type="text",text="Downstream denied.")],isError=True)
    return {"value":label+":"+arguments["item"]}
async def main():
    async with stdio_server() as (r,w):
        await server.run(r,w,server.create_initialization_options())
if __name__=="__main__":
    asyncio.run(main())
