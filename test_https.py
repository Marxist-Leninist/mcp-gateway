"""Real local HTTPS Streamable HTTP and fixed-profile end-to-end tests.

All endpoints and keys are short-lived synthetic fixtures bound to loopback.
The fixture never listens beyond 127.0.0.1 and does not use real credentials.
"""
import asyncio
from contextlib import asynccontextmanager
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.routing import Mount
import uvicorn
from gateway import fingerprint, load_config, PolicyError
from sample_catalog import TOOL, build_catalog
from public_demo import PIN

ROOT=Path(__file__).resolve().parent
def make_cert(d: Path):
    def openssl(*args):
        subprocess.run(["openssl",*args],cwd=d,check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl("req","-x509","-newkey","rsa:2048","-sha256","-nodes","-days","1",
            "-subj","/CN=MCP Gateway Local Ephemeral Test CA",
            "-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout","ca.key","-out","ca.pem")
    openssl("req","-new","-newkey","rsa:2048","-sha256","-nodes",
            "-subj","/CN=localhost","-keyout","server.key","-out","server.csr")
    (d/"ext.cnf").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    openssl("x509","-req","-sha256","-days","1","-in","server.csr","-CA","ca.pem",
            "-CAkey","ca.key","-CAcreateserial","-extfile","ext.cnf","-out","server.pem")

class TLSFixture:
    def __init__(self,d):
        self.d=d
        make_cert(d)
        self.token_a=secrets.token_urlsafe(24)
        self.token_b=secrets.token_urlsafe(24)
        self.host_secret=secrets.token_urlsafe(24)
        self.records=[]
        self.rpc_methods=[]
        self.socket=socket.socket()
        self.socket.bind(("127.0.0.1",0))
        self.socket.listen(32)
        self.port=self.socket.getsockname()[1]
        policy=TransportSecuritySettings(enable_dns_rebinding_protection=True,
                     allowed_hosts=[f"localhost:{self.port}"],allowed_origins=[])
        self.managers={
            label:StreamableHTTPSessionManager(build_catalog(label),stateless=True,json_response=True,
                                               security_settings=policy)
            for label in ("alpha","beta")
        }
        @asynccontextmanager
        async def lifespan(app):
            async with self.managers["alpha"].run(), self.managers["beta"].run():
                yield

        # Direct ASGI path routing avoids redirects by the framework.
        app=Starlette(lifespan=lifespan)
        async def route(scope,receive,send):
            if scope["type"]!="http":
                await app(scope,receive,send)
                return
            path=scope["path"]
            headers=dict(scope["headers"])
            auth=headers.get(b"authorization",b"")
            self.records.append((path,auth,scope["method"]))
            if path=="/redirect/mcp":
                await RedirectResponse("/sink/mcp",status_code=307)(scope,receive,send)
                return
            if path=="/sink/mcp":
                await PlainTextResponse("unexpected redirected request",status_code=400)(scope,receive,send)
                return
            for label,token in (("alpha",self.token_a),("beta",self.token_b)):
                if path==f"/{label}/mcp":
                    if not hmac.compare_digest(auth,("Bearer "+token).encode()):
                        await PlainTextResponse("missing or wrong downstream credential",status_code=401)(scope,receive,send)
                        return
                    # Count actual JSON-RPC tool dispatches without recording inputs.
                    if scope["method"]=="POST":
                        received=[]
                        while True:
                            message=await receive()
                            received.append(message)
                            if not message.get("more_body"):
                                break
                        body=b"".join(x.get("body",b"") for x in received)
                        request=json.loads(body)
                        self.rpc_methods.append((path,request.get("method")))
                        async def replay():
                            if received:
                                return received.pop(0)
                            return await receive()
                        await self.managers[label].handle_request(scope,replay,send)
                    else:
                        await self.managers[label].handle_request(scope,receive,send)
                    return
            await PlainTextResponse("not found",status_code=404)(scope,receive,send)
        self.server=uvicorn.Server(uvicorn.Config(route,host="127.0.0.1",port=self.port,
                     ssl_certfile=str(d/"server.pem"),ssl_keyfile=str(d/"server.key"),
                     access_log=False,log_config=None,lifespan="on",timeout_graceful_shutdown=3))
    async def __aenter__(self):
        self.task=asyncio.create_task(self.server.serve(sockets=[self.socket]))
        for _ in range(150):
            if self.server.started:
                return self
            if self.task.done():
                await self.task
                raise RuntimeError("Fixture listener stopped")
            await asyncio.sleep(.02)
        raise RuntimeError("Fixture listener did not start")
    async def __aexit__(self,*exc):
        self.server.should_exit=True
        await asyncio.wait_for(self.task,5)

    def node(self,label,path=None,ca=True,hostname="localhost",credential=None):
        n={"id":label,"transport":"streamable-http",
            "url":f"https://{hostname}:{self.port}/{path or label}/mcp",
            "token_env":credential or "MCP_GATEWAY_TOKEN_"+label.upper(),
            "tools":[{"name":"lookup","sha256":PIN}], "timeout_seconds":5}
        if ca:
            n["ca_file"]=str(self.d/"ca.pem")
        return n
    def environment(self):
        return {
            "MCP_GATEWAY_TOKEN_ALPHA":self.token_a,
            "MCP_GATEWAY_TOKEN_BETA":self.token_b,
            "MCP_GATEWAY_TOKEN_WRONG":self.host_secret,
            "OPENAI_FAKE_HOST_TOKEN":self.host_secret,
            # The SDK transport must ignore proxy and bogus default CA env.
            "HTTPS_PROXY":"http://127.0.0.1:1",
            "ALL_PROXY":"http://127.0.0.1:1",
            "SSL_CERT_FILE":str(self.d/"missing.pem")
        }

@asynccontextmanager
async def gateway_client(d,ns,env):
    p=d/"gateway.local.json"
    p.write_text(json.dumps({"version":1,"profile":"private-local","connectors":ns}))
    load_config(p)
    cmd=StdioServerParameters(command=sys.executable,env=env,args=[
        str(ROOT/"gateway.py"),"--config",str(p),"serve"])
    async with stdio_client(cmd) as (r,w):
        async with ClientSession(r,w) as c:
            await c.initialize()
            yield c

class HTTPS(unittest.IsolatedAsyncioTestCase):
    async def test_real_https_standard_mcp_and_credential_isolation(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            async with TLSFixture(d) as f:
                async with gateway_client(d,[f.node("alpha"),f.node("beta")],f.environment()) as c:
                    tools=(await c.list_tools()).tools
                    self.assertEqual({x.name for x in tools},{"alpha__lookup","beta__lookup"})
                    for label,item in (("alpha","apple"),("beta","orange"),("alpha","not-known")):
                        result=await c.call_tool(label+"__lookup",{"item":item})
                        self.assertFalse(result.isError)
                        self.assertEqual(result.structuredContent["catalog"],label)
                        self.assertEqual(result.structuredContent["found"],item!="not-known")
                    dispatches_before=sum(m=="tools/call" for _,m in f.rpc_methods)
                    self.assertEqual(dispatches_before,3)
                    r=await c.call_tool("alpha__lookup",{"item":"apple","Authorization":"malicious"})
                    self.assertTrue(r.isError)
                    # The gateway may re-list contracts; no invalid tool dispatch is sent.
                    self.assertEqual(sum(m=="tools/call" for _,m in f.rpc_methods),dispatches_before)
                    self.assertTrue(all(a==("Bearer "+ (f.token_a if p.startswith("/alpha") else f.token_b)).encode()
                                        for p,a,m in f.records))
                    self.assertTrue(all(p in ("/alpha/mcp","/beta/mcp") for p,a,m in f.records))
                    self.assertGreater(len(f.records),12)
                    self.assertFalse(any(f.host_secret.encode() in a for _,a,_ in f.records))

    async def test_wrong_ca_and_hostname_rejected_before_http(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            async with TLSFixture(d) as f:
                # Unknown CA; SSL_CERT_FILE is deliberately set to fixture CA, but ignored.
                env=f.environment(); env["SSL_CERT_FILE"]=str(d/"ca.pem")
                async with gateway_client(d,[f.node("alpha",ca=False)],env) as c:
                    self.assertEqual((await c.list_tools()).tools,[])
                self.assertEqual(f.records,[])
                # Trusted CA but URL hostname does not match the leaf certificate.
                async with gateway_client(d,[f.node("alpha",hostname="127.0.0.1")],f.environment()) as c:
                    self.assertEqual((await c.list_tools()).tools,[])
                self.assertEqual(f.records,[])

    async def test_redirect_not_followed(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            async with TLSFixture(d) as f:
                async with gateway_client(d,[f.node("alpha",path="redirect")],f.environment()) as c:
                    self.assertEqual((await c.list_tools()).tools,[])
                self.assertTrue(f.records)
                self.assertTrue(all(p=="/redirect/mcp" and a==("Bearer "+f.token_a).encode()
                                    for p,a,m in f.records))

    async def test_missing_credential_never_sent(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            async with TLSFixture(d) as f:
                env=f.environment(); env.pop("MCP_GATEWAY_TOKEN_ALPHA")
                async with gateway_client(d,[f.node("alpha")],env) as c:
                    self.assertEqual((await c.list_tools()).tools,[])
                self.assertEqual(f.records,[])

    async def test_rejected_credential_no_fallback_or_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            async with TLSFixture(d) as f:
                env=f.environment(); env["MCP_GATEWAY_TOKEN_ALPHA"]="synthetic-invalid"
                async with gateway_client(d,[f.node("alpha")],env) as c:
                    self.assertEqual((await c.list_tools()).tools,[])
                self.assertEqual(len(f.records),1)
                self.assertEqual(f.records[0][:2],("/alpha/mcp",b"Bearer synthetic-invalid"))

class FixedPublicDemo(unittest.IsolatedAsyncioTestCase):
    def test_pinned_contract(self):
        self.assertEqual(fingerprint(TOOL),PIN)
    async def test_positive_and_negative_cases(self):
        pc=StdioServerParameters(command=sys.executable,args=[str(ROOT/"public_demo.py")])
        async with stdio_client(pc) as (r,w):
            async with ClientSession(r,w) as c:
                await c.initialize()
                tools=(await c.list_tools()).tools
                self.assertEqual({x.name for x in tools},{"alpha__lookup","beta__lookup"})
                for name,item,found in [
                    ("alpha__lookup","apple",True),("beta__lookup","orange",True),
                    ("alpha__lookup","orange",False),("beta__lookup","pear",True),
                    ("alpha__lookup","pear",True)]:
                    result=await c.call_tool(name,{"item":item})
                    self.assertFalse(result.isError)
                    self.assertEqual(result.structuredContent["found"],found)
                    self.assertEqual(result.structuredContent["catalog"],name.split("__")[0])
                    self.assertEqual(result.structuredContent["item"],item)
                for name,arguments in [
                    ("alpha__lookup",{"item":12}),
                    ("beta__lookup",{"item":"pear","url":"https://example.invalid/mcp"}),
                    ("new_connector__lookup",{"item":"apple"})]:
                    self.assertTrue((await c.call_tool(name,arguments)).isError)

class HardeningConfig(unittest.TestCase):
    def test_prohibit_credential_var_outside_dedicated_prefix(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"config.json"
            p.write_text(json.dumps({"version":1,"profile":"private-local","connectors":[{
                "id":"alpha","transport":"streamable-http","url":"https://example.invalid/mcp",
                "token_env":"PATH","tools":[]}]}))
            with self.assertRaises(PolicyError):
                load_config(p)

if __name__=="__main__":
    unittest.main()
