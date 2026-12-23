"""Local single-principal MCP federation. No network listener or arbitrary dispatch."""
from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sys
import ssl
import certifi
from typing import Any
from urllib.parse import urlsplit

import httpx
import jsonschema
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

MAX_CONFIG = 1_000_000
MAX_DESCRIPTOR = 64_000
MAX_ARGS = 256_000
MAX_RESULT = 2_000_000
MAX_PAGES = 8
MAX_TOOLS = 128
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")
TOKEN_ENV = re.compile(r"MCP_GATEWAY_TOKEN_[A-Z0-9_]{1,44}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
log = logging.getLogger("mcp-gateway")


class PolicyError(ValueError):
    pass


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()


def exact_keys(obj: Any, keys: set[str], required: set[str]) -> None:
    if not isinstance(obj, dict) or not required <= set(obj) <= keys:
        raise PolicyError("Unknown or missing configuration fields")


def no_remote_refs(value: Any) -> None:
    if isinstance(value, list):
        for x in value:
            no_remote_refs(x)
    elif isinstance(value, dict):
        for k, v in value.items():
            if k in ("$ref", "$dynamicRef", "$recursiveRef"):
                if not isinstance(v, str) or not (v == "#" or v.startswith("#/")):
                    raise PolicyError("Only local JSON Schema references are supported")
            if k in ("$id", "$schema"):
                if k == "$id" or v not in ("https://json-schema.org/draft/2020-12/schema",
                                            "http://json-schema.org/draft-07/schema#"):
                    raise PolicyError("Unsupported schema identifier")
            no_remote_refs(v)


def validate_schema(s: dict[str, Any]) -> None:
    if not isinstance(s, dict) or s.get("type") != "object":
        raise PolicyError("Tool schema must be an object schema")
    no_remote_refs(s)
    jsonschema.validators.validator_for(s).check_schema(s)


def descriptor(tool: types.Tool) -> dict:
    # Only reviewed fields are eligible; task execution and UI metadata are unsupported.
    if tool.execution is not None or tool.meta is not None:
        raise PolicyError("Tool requires unsupported execution or metadata capabilities")
    result = tool.model_dump(mode="json", by_alias=True, exclude_none=True,
                             include={"name", "title", "description", "inputSchema",
                                      "outputSchema", "annotations"})
    if len(canonical(result)) > MAX_DESCRIPTOR:
        raise PolicyError("Tool descriptor exceeds limit")
    if not NAME.fullmatch(tool.name):
        raise PolicyError("Unsupported downstream tool name")
    validate_schema(tool.inputSchema)
    if tool.outputSchema is not None:
        validate_schema(tool.outputSchema)
    return result


def fingerprint(tool: types.Tool) -> str:
    return hashlib.sha256(canonical(descriptor(tool))).hexdigest()


def read_only(tool: types.Tool) -> bool:
    return bool(tool.annotations and tool.annotations.readOnlyHint is True and
                tool.annotations.destructiveHint is False)


def load_config(path: Path) -> dict:
    # CLI-selected local administrator file; never accepts a URL or tool argument.
    if path.stat().st_size > MAX_CONFIG:
        raise PolicyError("Configuration exceeds limit")
    c = json.loads(path.read_text())
    exact_keys(c, {"version", "connectors", "profile"}, {"version", "connectors", "profile"})
    if c["version"] != 1 or c["profile"] != "private-local":
        raise PolicyError("Unsupported profile or version")
    if not isinstance(c["connectors"], list) or not 1 <= len(c["connectors"]) <= 16:
        raise PolicyError("Expected one to sixteen connectors")
    aliases = set()
    credential_envs = set()
    count = 0
    for node in c["connectors"]:
        exact_keys(node, {"id", "transport", "command", "args", "url", "token_env",
                         "tools", "timeout_seconds", "ca_file"},
                   {"id", "transport", "tools"})
        alias = node["id"]
        if not isinstance(alias, str) or not NAME.fullmatch(alias) or "__" in alias or alias in aliases:
            raise PolicyError("Invalid or duplicate connector identifier")
        aliases.add(alias)
        timeout = node.get("timeout_seconds", 15)
        if type(timeout) is not int or not 1 <= timeout <= 60:
            raise PolicyError("Timeout outside 1–60 seconds")
        if node["transport"] == "stdio":
            if any(k in node for k in ("url","token_env","ca_file")) or not os.path.isabs(node.get("command","")):
                raise PolicyError("stdio requires an absolute local executable only")
            args = node.get("args", [])
            if not isinstance(args,list) or len(args)>32 or any(not isinstance(x,str) for x in args):
                raise PolicyError("Invalid stdio arguments")
        elif node["transport"] == "streamable-http":
            if any(k in node for k in ("command","args")):
                raise PolicyError("HTTP connector cannot launch commands")
            u = urlsplit(node.get("url",""))
            if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment or u.query:
                raise PolicyError("HTTP connector requires fixed HTTPS URL without userinfo/query")
            ca_file = node.get("ca_file")
            if ca_file is not None:
                if not isinstance(ca_file,str) or not os.path.isabs(ca_file) or not Path(ca_file).is_file():
                    raise PolicyError("Private CA file must be an explicit absolute local file")
            token = node.get("token_env")
            if token is not None:
                if not isinstance(token,str) or not TOKEN_ENV.fullmatch(token) or token in credential_envs:
                    raise PolicyError("Use a dedicated MCP_GATEWAY_TOKEN_ variable per connector")
                credential_envs.add(token)
        else:
            raise PolicyError("Unsupported transport")
        if not isinstance(node["tools"],list) or len(node["tools"])>MAX_TOOLS:
            raise PolicyError("Invalid tool allowlist")
        names = set()
        for t in node["tools"]:
            exact_keys(t, {"name","sha256"}, {"name","sha256"})
            name = t["name"]
            if not isinstance(name,str) or not NAME.fullmatch(name) or name in names:
                raise PolicyError("Invalid or duplicate tool name")
            if not isinstance(t["sha256"],str) or not HEX.fullmatch(t["sha256"]):
                raise PolicyError("Missing reviewed contract fingerprint")
            if len(alias+"__"+name)>64:
                raise PolicyError("Namespaced tool name exceeds 64 characters")
            names.add(name)
            count += 1
    if count>MAX_TOOLS:
        raise PolicyError("Too many enabled tools")
    return c


@asynccontextmanager
async def session(node: dict):
    timeout = node.get("timeout_seconds",15)
    if node["transport"] == "stdio":
        # SDK supplies its minimal safe default environment, never the gateway's token envs.
        params = StdioServerParameters(command=node["command"],args=node.get("args",[]),env={})
        async with stdio_client(params,errlog=sys.stderr) as (r,w):
            async with ClientSession(r,w,read_timeout_seconds=timedelta(seconds=timeout)) as s:
                await s.initialize()
                yield s
    else:
        headers = {}
        if env := node.get("token_env"):
            token = os.environ.get(env)
            if not token or "\n" in token or "\r" in token:
                raise PolicyError("Downstream credential unavailable or malformed")
            headers["Authorization"] = "Bearer "+token
        # Explicit trust roots; no SSL_CERT_FILE or proxy environment inheritance.
        verify = ssl.create_default_context(cafile=certifi.where())
        if ca_file := node.get("ca_file"):
            verify.load_verify_locations(cafile=ca_file)
        # No caller/header/token forwarding, automatic redirect, proxy or retries.
        transport = httpx.AsyncHTTPTransport(verify=verify,trust_env=False,retries=0)
        async with httpx.AsyncClient(headers=headers,follow_redirects=False,trust_env=False,
                                     timeout=timeout,transport=transport) as http:
            async with streamable_http_client(node["url"],http_client=http) as (r,w,_):
                async with ClientSession(r,w,read_timeout_seconds=timedelta(seconds=timeout)) as s:
                    await s.initialize()
                    yield s


async def find_tools(s: ClientSession) -> dict[str,types.Tool]:
    seen, cursors = {}, set()
    cursor = None
    for _ in range(MAX_PAGES):
        page = await s.list_tools(cursor=cursor)
        for tool in page.tools:
            if tool.name in seen or len(seen)>=MAX_TOOLS:
                raise PolicyError("Ambiguous or oversized downstream catalog")
            seen[tool.name] = tool
        cursor = page.nextCursor
        if cursor is None:
            return seen
        if cursor in cursors:
            raise PolicyError("Repeated downstream pagination cursor")
        cursors.add(cursor)
    raise PolicyError("Downstream pagination limit exceeded")


def check_tool(tool: types.Tool | None, expected: str) -> types.Tool:
    if tool is None or fingerprint(tool) != expected:
        raise PolicyError("Approved downstream tool contract changed or disappeared")
    if not read_only(tool):
        raise PolicyError("Local v0.1 only permits explicitly reviewed non-destructive read-only tools")
    return tool


def failure(msg: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text",text=msg)],isError=True)


class Gateway:
    def __init__(self, config: dict):
        self.routes = {}
        self.nodes = config["connectors"]
        for node in self.nodes:
            for tool in node["tools"]:
                name = node["id"]+"__"+tool["name"]
                if name in self.routes:
                    raise PolicyError("Namespaced routing collision")
                self.routes[name] = (node,tool)
        self.gate = asyncio.Semaphore(4)

    async def discover(self) -> list[types.Tool]:
        out = []
        for node in self.nodes:
            if not node["tools"]:
                continue
            try:
                async with asyncio.timeout(node.get("timeout_seconds",15)):
                    async with session(node) as s:
                        live = await find_tools(s)
                        for t in node["tools"]:
                            try:
                                tool = check_tool(live.get(t["name"]),t["sha256"])
                            except (PolicyError, jsonschema.SchemaError):
                                log.warning("Reviewed contract unavailable: %s/%s",node["id"],t["name"])
                                continue
                            out.append(tool.model_copy(update={
                                "name":node["id"]+"__"+tool.name,
                                "title":f"[{node['id']}] {tool.title or tool.name}",
                                "description":f"Downstream connector: {node['id']}; original tool: {tool.name}. "+
                                              (tool.description or ""),
                                "icons":None,
                            }))
            except Exception:
                log.warning("Downstream discovery unavailable: %s",node["id"])
        return out

    async def call(self,name: str,args: dict) -> types.CallToolResult:
        route = self.routes.get(name)
        if route is None:
            return failure("Tool is not explicitly configured and reviewed.")
        node,entry = route
        try:
            if len(canonical(args)) > MAX_ARGS:
                return failure("Arguments exceed limit.")
            async with asyncio.timeout(node.get("timeout_seconds",15)):
                async with self.gate:
                    async with session(node) as s:
                        tool = check_tool((await find_tools(s)).get(entry["name"]),entry["sha256"])
                        # Validate independently, even if host skips discovery/validation.
                        validator = jsonschema.validators.validator_for(tool.inputSchema)
                        if not validator(tool.inputSchema).is_valid(args):
                            return failure("Arguments do not match reviewed input schema.")
                        # Exactly one call. If outcome unknown, do not retry.
                        result = await s.call_tool(tool.name,args)
                        if len(canonical(result.model_dump(mode="json",by_alias=True,exclude_none=True)))>MAX_RESULT:
                            return failure("Downstream response exceeds gateway limit; no retry.")
                        if not result.isError and tool.outputSchema is not None:
                            out_validator = jsonschema.validators.validator_for(tool.outputSchema)
                            if not out_validator(tool.outputSchema).is_valid(result.structuredContent):
                                return failure("Downstream returned invalid structured output.")
                        # Preserve downstream result/error; no fake success, no approval fabrication.
                        # Unknown metadata/UI capabilities are not exposed in v0.1.
                        return result.model_copy(update={"meta":None})
        except (PolicyError,jsonschema.SchemaError):
            return failure("Approved route or contract is unavailable; blocked before dispatch where possible.")
        except Exception:
            log.warning("Downstream operation failed or outcome unknown: %s", name)
            return failure("Downstream unavailable, approval unsupported, or outcome unknown; not retried.")


def build_server(g: Gateway) -> Server:
    server = Server("MCP Gateway",version="0.1.1")
    @server.list_tools()
    async def list_tools():
        return await g.discover()
    @server.call_tool(validate_input=False)
    async def call_tool(name,arguments):
        return await g.call(name,arguments)
    return server


async def serve(c):
    server = build_server(Gateway(c))
    async with stdio_server() as (r,w):
        await server.run(r,w,server.create_initialization_options())


async def inspect_node(c,alias):
    node = next((x for x in c["connectors"] if x["id"]==alias),None)
    if node is None:
        raise PolicyError("No such connector")
    async with asyncio.timeout(node.get("timeout_seconds",15)):
        async with session(node) as s:
            found = []
            for t in (await find_tools(s)).values():
                try:
                    found.append({"tool":descriptor(t),"sha256":fingerprint(t),"eligible":read_only(t)})
                except (PolicyError,jsonschema.SchemaError):
                    found.append({"name":t.name,"eligible":False,"reason":"unsupported contract"})
            print(json.dumps(found,indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config",required=True,type=Path)
    parser.add_argument("command",choices=["serve","inspect"])
    parser.add_argument("connector",nargs="?")
    ns = parser.parse_args()
    logging.basicConfig(level=logging.WARNING,format="%(levelname)s %(name)s %(message)s")
    # Avoid transport loggers exposing URLs or debugging request/response details.
    for name in ("httpx","httpcore","mcp"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        c = load_config(ns.config)
        if ns.command=="serve":
            asyncio.run(serve(c))
        else:
            if not ns.connector:
                parser.error("inspect requires connector id")
            asyncio.run(inspect_node(c,ns.connector))
    except Exception:
        print("MCP Gateway configuration or initialization failed.",file=sys.stderr)
        raise SystemExit(1)


if __name__=="__main__":
    main()
