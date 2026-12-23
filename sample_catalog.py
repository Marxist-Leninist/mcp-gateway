"""Fixed, synthetic catalog fixtures; never read user data."""
import asyncio
import argparse
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

CATALOGS = {
    "alpha": {"apple": "Synthetic red fruit entry.", "pear": "Synthetic green fruit entry."},
    "beta": {"orange": "Synthetic citrus fruit entry.", "pear": "Synthetic reference entry."},
}
TOOL = types.Tool(
    name="lookup",
    title="Lookup catalog item",
    description="Find an exact item in the fixed synthetic catalog. No user data.",
    inputSchema={
        "type":"object","properties":{"item":{"type":"string","minLength":1,"maxLength":40}},
        "required":["item"],"additionalProperties":False,
    },
    outputSchema={
        "type":"object","properties":{
            "catalog":{"type":"string","enum":["alpha","beta"]},
            "item":{"type":"string"},
            "found":{"type":"boolean"},
            "description":{"type":["string","null"]},
        },"required":["catalog","item","found","description"],"additionalProperties":False,
    },
    annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False,
                                     idempotentHint=True,openWorldHint=False),
)

def build_catalog(label):
    if label not in CATALOGS:
        raise ValueError("Unknown fixed catalog")
    server=Server("MCP Gateway synthetic "+label,version="0.1.1")
    @server.list_tools()
    async def list_tools():
        return [TOOL.model_copy(deep=True)]
    @server.call_tool()
    async def call_tool(name,arguments):
        if name!="lookup":
            return types.CallToolResult(content=[types.TextContent(type="text",text="Unknown tool.")],isError=True)
        item=arguments["item"].lower()
        description=CATALOGS[label].get(item)
        return {"catalog":label,"item":item,"found":description is not None,"description":description}
    return server

async def serve(label):
    server=build_catalog(label)
    async with stdio_server() as (r,w):
        await server.run(r,w,server.create_initialization_options())

def main():
    p=argparse.ArgumentParser()
    p.add_argument("catalog",choices=("alpha","beta"))
    args=p.parse_args()
    asyncio.run(serve(args.catalog))
if __name__=="__main__":
    main()
