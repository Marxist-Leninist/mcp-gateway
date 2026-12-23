import asyncio
import copy
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import unittest

import httpx
from jsonschema import Draft202012Validator
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from connection_registry import (Registry,RegistryError,validate_url,direct_plan,portable_mcp,
                                 gateway_config,validate_entry)
from same_service_template import candidate,verify_conservative_same_service
from gateway import load_config,fingerprint
from sample_catalog import TOOL
from test_https import TLSFixture,gateway_client

ROOT=Path(__file__).resolve().parent
def entry(id="alpha",url="https://api.example.invalid/mcp",**extra):
    return {"id":id,"url":url,"scope":"remote","auth":"none","tools":[],**extra}

class LocalRegistry(unittest.TestCase):
    def test_crud_scoped_isolation_and_mode(self):
        with tempfile.TemporaryDirectory() as d:
            a=Registry(Path(d)/"a"/"connections.json")
            b=Registry(Path(d)/"b"/"connections.json")
            a.add(entry());b.add(entry("beta","https://other.example.invalid/mcp"))
            self.assertEqual([x["id"] for x in a.list()],["alpha"])
            self.assertEqual([x["id"] for x in b.list()],["beta"])
            self.assertEqual(stat.S_IMODE(a.path.stat().st_mode),0o600)
            self.assertEqual(stat.S_IMODE(a.parent.stat().st_mode),0o700)
            a.remove("alpha");self.assertEqual(a.list(),[])
            self.assertEqual(len(b.list()),1)
    def test_symlink_and_world_readable_refused(self):
        with tempfile.TemporaryDirectory() as d:
            r=Registry(Path(d)/"safe"/"registry.json")
            r.add(entry())
            r.path.chmod(0o644)
            with self.assertRaises(RegistryError):r.list()
            r.path.chmod(0o600)
            link=Path(d)/"safe"/"link.json";link.symlink_to(r.path)
            with self.assertRaises(RegistryError):Registry(link).list()
            parent=Path(d)/"unsafe";parent.mkdir(mode=0o755)
            with self.assertRaises(RegistryError):Registry(parent/"db.json")
    def test_add_duplicate_and_pin_change_require_explicit_review(self):
        with tempfile.TemporaryDirectory() as d:
            r=Registry(Path(d)/"registry.json")
            r.add(entry())
            with self.assertRaises(RegistryError):r.add(entry())
            with self.assertRaises(RegistryError):gateway_config(r.list())
            self.assertEqual(gateway_config(r.list(),inspect_only=True)["connectors"][0]["tools"],[])
            r.pin("alpha","lookup","a"*64)
            with self.assertRaises(RegistryError):r.pin("alpha","lookup","b"*64)
            r.pin("alpha","lookup","b"*64,replace=True)
            self.assertEqual(r.list()[0]["tools"],[{"name":"lookup","sha256":"b"*64}])
    def test_raw_credentials_and_unsupported_destinations_refused(self):
        for url in ("http://test.example/mcp","https://user:pass@example.invalid/mcp",
                    "https://example.invalid/mcp?token=abc","https://example.invalid/mcp#x",
                    "https://@example.invalid/mcp","https://example.invalid/mcp?",
                    "https://example.invalid/mcp#","https://example.invalid:/mcp",
                    "https://example.invalid/%2fmcp","https://example.invalid/%252e/mcp",
                    "https://169.254.169.254/mcp","https://0.0.0.0/mcp",
                    "https://127.0.0.1/mcp","https://0x7f000001/mcp","https://2130706433/mcp",
                    "https://localhost/mcp","https://x.local/mcp","https://x.example/%2e%2e/mcp",
                    "https://x.example/%00mcp","https://x.example\\@evil.example/mcp"):
            with self.subTest(url=url),self.assertRaises(RegistryError):validate_url(url,"remote")
        for url in ("https://127.0.0.1:8443/mcp","https://[::1]:8443/mcp","https://device.local/mcp"):
            self.assertEqual(validate_url(url,"private-network"),url)
        with self.assertRaises(RegistryError):validate_url("https://169.254.169.254/mcp","private-network")
        with self.assertRaises(RegistryError):validate_entry(entry(raw_token="SECRET"))
        with self.assertRaises(RegistryError):validate_entry(entry(auth="oauth",token_env="SECRET"))
    def test_export_never_grants_approval_or_stores_credentials(self):
        e=entry(auth="oauth",token_env="MCP_GATEWAY_TOKEN_ALPHA",
                tools=[{"name":"lookup","sha256":"a"*64}])
        p=direct_plan([e]);m=portable_mcp([e]);g=gateway_config([e])
        self.assertEqual(p["connections"],[{"id":"alpha","url":e["url"],"scope":"remote","authHint":"oauth"}])
        self.assertEqual(m["mcpServers"],{"alpha":{"type":"streamable-http","url":e["url"]}})
        self.assertEqual(g["connectors"][0]["token_env"],"MCP_GATEWAY_TOKEN_ALPHA")
        self.assertNotIn("token_env",json.dumps(p));self.assertNotIn("token_env",json.dumps(m))
        with self.assertRaises(RegistryError):gateway_config([entry(auth="oauth",tools=e["tools"])])
        with self.assertRaises(RegistryError):gateway_config([e,{**e,"id":"beta"}])
    def test_real_cli_add_pin_export_then_gateway_loader(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"registry.json"
            cmd=[sys.executable,str(ROOT/"connection_registry.py"),"--registry",str(p)]
            subprocess.run(cmd+["add","alpha","https://example.invalid/mcp","--scope","remote","--auth","none"],check=True)
            subprocess.run(cmd+["pin","alpha","lookup","f"*64],check=True)
            out=subprocess.check_output(cmd+["export","gateway"])
            cfg=Path(d)/"gateway.json";cfg.write_bytes(out)
            self.assertEqual(load_config(cfg)["connectors"][0]["tools"],[{"name":"lookup","sha256":"f"*64}])
    def test_same_service_template_strictness(self):
        original=candidate();self.assertTrue(verify_conservative_same_service(original))
        for change in ["https://{host}/private/mcp","https://{deployment}.gateway.example/other","http://{deployment}.gateway.example/private/mcp"]:
            d=copy.deepcopy(original);d["mcpServers"]["gateway"]["extensions"]["com.openai"]["urlTemplates"]=[change]
            with self.assertRaises(RegistryError):verify_conservative_same_service(d)
        d=copy.deepcopy(original);d["mcpServers"]["extra"]=d["mcpServers"]["gateway"]
        with self.assertRaises(RegistryError):verify_conservative_same_service(d)
    def test_portable_schema_and_documented_extension_are_distinct(self):
        path=os.environ.get("MCP_TEST_PORTABLE_SCHEMA")
        if not path:self.skipTest("Provide fetched public schema for this test")
        schema=json.loads(Path(path).read_text())
        val=Draft202012Validator(schema)
        self.assertTrue(val.is_valid(portable_mcp([entry()])))
        d=candidate()
        # Generic Agent Plugins schema does not declare OpenAI's platform-specific server extensions.
        self.assertFalse(val.is_valid(d))
        core=copy.deepcopy(d);core["mcpServers"]["gateway"].pop("extensions")
        self.assertTrue(val.is_valid(core))
        self.assertTrue(verify_conservative_same_service(d))

class LiveSynthetic(unittest.IsolatedAsyncioTestCase):
    async def test_direct_connections_and_private_gateway_exports(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);fdir=d/"fixture";fdir.mkdir()
            async with TLSFixture(fdir) as f:
                reg=Registry(d/"registry.json")
                for label in ("alpha","beta"):
                    n=f.node(label)
                    reg.add(entry(label,n["url"],scope="private-network",auth="oauth",
                                  token_env=n["token_env"],ca_file=n["ca_file"]))
                    reg.pin(label,"lookup",fingerprint(TOOL))
                plan=direct_plan(reg.list())
                ctx=ssl.create_default_context(cafile=str(f.d/"ca.pem"))
                for route,label,token in zip(plan["connections"],("alpha","beta"),(f.token_a,f.token_b)):
                    async with httpx.AsyncClient(verify=ctx,headers={"Authorization":"Bearer "+token},follow_redirects=False,trust_env=False) as http:
                        async with streamable_http_client(route["url"],http_client=http) as (rr,ww,_):
                            async with ClientSession(rr,ww) as c:
                                await c.initialize()
                                self.assertEqual([t.name for t in (await c.list_tools()).tools],["lookup"])
                                res=await c.call_tool("lookup",{"item":"pear"})
                                self.assertFalse(res.isError);self.assertEqual(res.structuredContent["catalog"],label)
                self.assertEqual(sum(m=="tools/call" for _,m in f.rpc_methods),2)
                g=gateway_config(reg.list())
                async with gateway_client(d,g["connectors"],f.environment()) as c:
                    self.assertEqual({t.name for t in (await c.list_tools()).tools},{"alpha__lookup","beta__lookup"})
                    for label in ("alpha","beta"):
                        res=await c.call_tool(label+"__lookup",{"item":"pear"})
                        self.assertFalse(res.isError);self.assertEqual(res.structuredContent["catalog"],label)
                    denied=await c.call_tool("alpha__unreviewed",{})
                    self.assertTrue(denied.isError)
                self.assertEqual(sum(m=="tools/call" for _,m in f.rpc_methods),4)
                for path,auth,_ in f.records:
                    self.assertEqual(auth,("Bearer "+(f.token_a if path.startswith("/alpha") else f.token_b)).encode())

if __name__=="__main__":unittest.main()
