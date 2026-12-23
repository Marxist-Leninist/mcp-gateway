import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from gateway import Gateway, PolicyError, check_tool, descriptor, find_tools, fingerprint, load_config, session

ROOT=Path(__file__).resolve().parent
def node(alias, variant="normal", tools=None):
    return {"id":alias,"transport":"stdio","command":sys.executable,
            "args":[str(ROOT/"demo_server.py"),alias,variant],"tools":tools or [],
            "timeout_seconds":6}

class Contracts(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async with session(node("inspect")) as s:
            self.tools=await find_tools(s)
        self.pin=fingerprint(self.tools["lookup"])
        self.writepin=fingerprint(self.tools["write"])

    def test_descriptor_sha_deterministic(self):
        self.assertEqual(self.pin,fingerprint(self.tools["lookup"]))
        self.assertNotEqual(self.pin,self.writepin)

    def test_remote_ref_rejected(self):
        t=self.tools["lookup"].model_copy(update={"inputSchema":{"type":"object","$ref":"https://example.invalid/schema"}})
        with self.assertRaises(PolicyError):
            descriptor(t)

    def test_annotation_mutation_rejected(self):
        t=self.tools["lookup"].model_copy(update={"annotations":types.ToolAnnotations(readOnlyHint=True,destructiveHint=True)})
        with self.assertRaises(PolicyError):
            check_tool(t,self.pin)
        with self.assertRaises(PolicyError):
            check_tool(t,fingerprint(t))

    async def test_read_only_not_assumed(self):
        t=self.tools["lookup"].model_copy(update={"annotations":types.ToolAnnotations(readOnlyHint=True)})
        self.assertTrue((await Gateway({"connectors":[]}).call("not_allowed",{})).isError)
        with self.assertRaises(PolicyError):
            check_tool(t,fingerprint(t))

    def test_ui_metadata_blocked(self):
        t=self.tools["lookup"].model_copy(update={"meta":{"unknown":"hidden"}})
        with self.assertRaises(PolicyError):
            fingerprint(t)

    async def test_end_to_end_stdio_gateway(self):
        allow=[{"name":"lookup","sha256":self.pin}]
        # Explicitly pinned mutation remains ineligible; denied route never dispatched.
        nodes=[node("alpha",tools=allow+[{"name":"write","sha256":self.writepin}]),
               node("beta",tools=allow),node("drift","drift",allow),
               node("dup","duplicate",allow)]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"gateway.local.json"
            p.write_text(json.dumps({"version":1,"profile":"private-local","connectors":nodes}))
            load_config(p)
            params=StdioServerParameters(command=sys.executable,args=[str(ROOT/"gateway.py"),"--config",str(p),"serve"])
            async with stdio_client(params) as (r,w):
                async with ClientSession(r,w) as c:
                    await c.initialize()
                    listed=(await c.list_tools()).tools
                    self.assertEqual({t.name for t in listed},{"alpha__lookup","beta__lookup"})
                    for t in listed:
                        self.assertTrue(t.annotations.readOnlyHint)
                        self.assertFalse(t.annotations.destructiveHint)
                        self.assertEqual(t.inputSchema,self.tools["lookup"].inputSchema)
                        self.assertEqual(t.outputSchema,self.tools["lookup"].outputSchema)
                    for a in ("alpha","beta"):
                        result=await c.call_tool(a+"__lookup",{"item":"orange"})
                        self.assertFalse(result.isError)
                        self.assertEqual(result.structuredContent,{"value":a+":orange"})
                    denied=await c.call_tool("alpha__lookup",{"item":"denied"})
                    self.assertTrue(denied.isError)
                    self.assertIn("Downstream denied",denied.content[0].text)
                    for name,args in [
                        ("alpha__lookup",{"item":12}),
                        ("alpha__lookup",{"item":"ok","url":"https://example.invalid"}),
                        ("alpha__write",{"item":"ok"}),
                        ("drift__lookup",{"item":"ok"}),
                        ("dup__lookup",{"item":"ok"}),
                        ("untrusted__lookup",{"item":"ok"})]:
                        result=await c.call_tool(name,args)
                        self.assertTrue(result.isError,(name,args,result))

class Config(unittest.TestCase):
    def read(self,ns):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"gateway.local.json"
            p.write_text(json.dumps({"version":1,"profile":"private-local","connectors":ns}))
            return load_config(p)
    def test_unknown_fields(self):
        n=node("alpha"); n["headers"]={"Authorization":"untrusted"}
        with self.assertRaises(PolicyError):self.read([n])
    def test_alias_collision(self):
        with self.assertRaises(PolicyError):self.read([node("alpha"),node("alpha")])
    def test_relative_executable(self):
        n=node("alpha");n["command"]="python"
        with self.assertRaises(PolicyError):self.read([n])
    def test_no_inline_credentials(self):
        for url in ["http://example.invalid/mcp","https://user:pass@example.invalid/mcp","https://example.invalid/mcp?token=bad","https://example.invalid/mcp#secret"]:
            with self.subTest(url=url),self.assertRaises(PolicyError):
                self.read([{"id":"a","transport":"streamable-http","url":url,"tools":[]}])
    def test_credential_isolation(self):
        n={"id":"a","transport":"streamable-http","url":"https://example.invalid/mcp","tools":[],"token_env":"MCP_GATEWAY_TOKEN_CATALOG"}
        self.read([n])
        with self.assertRaises(PolicyError):self.read([n,{**n,"id":"b"}])
    def test_unsafe_config_field(self):
        with self.assertRaises(PolicyError):self.read([{**node("a"),"allow_all":True}])
    def test_no_missing_pin(self):
        with self.assertRaises(PolicyError): self.read([node("a",tools=[{"name":"lookup","sha256":"unreviewed"}])])

if __name__=="__main__":
    unittest.main()
