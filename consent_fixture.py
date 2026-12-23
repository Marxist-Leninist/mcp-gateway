"""Synthetic approval interaction used only by tests; no private or real data."""
import asyncio
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

TOOL=types.Tool(name="protected_lookup",description="Read a synthetic record after consent.",
                inputSchema={"type":"object","properties":{},"additionalProperties":False},
                annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False))
server=Server("Synthetic consent fixture")
@server.list_tools()
async def list_tools():
    return [TOOL]
@server.call_tool()
async def call_tool(name,arguments):
    try:
        decision=await server.request_context.session.elicit_form(
            message="May the test client read the synthetic record?",
            requestedSchema={"type":"object","properties":{"allow":{"type":"boolean"}},
                             "required":["allow"]})
    except Exception:
        return types.CallToolResult(content=[types.TextContent(type="text",text="Synthetic consent not supported.")],isError=True)
    if decision.action!="accept" or not decision.content or decision.content.get("allow") is not True:
        return types.CallToolResult(content=[types.TextContent(type="text",text="Synthetic consent not granted.")],isError=True)
    return {"record":"SYNTHETIC_RECORD_ALLOWED"}
async def main():
    async with stdio_server() as (r,w):
        await server.run(r,w,server.create_initialization_options())
if __name__=="__main__":
    asyncio.run(main())
