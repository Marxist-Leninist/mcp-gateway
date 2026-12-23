"""Verify unsupported approval interactions fail closed over actual MCP."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from mcp import ClientSession,StdioServerParameters,types
from mcp.client.stdio import stdio_client
from consent_fixture import TOOL
from gateway import fingerprint

ROOT=Path(__file__).resolve().parent
class Consent(unittest.IsolatedAsyncioTestCase):
    async def test_real_explicit_synthetic_approval_and_gateway_denial(self):
        fixture=StdioServerParameters(command=sys.executable,args=[str(ROOT/"consent_fixture.py")])
        received=[]
        async def synthetic_approval(context,params):
            received.append(params.message)
            return types.ElicitResult(action="accept",content={"allow":True})
        # Positive control proves an actual MCP elicitation is necessary and can work.
        async with stdio_client(fixture) as (r,w):
            async with ClientSession(r,w,elicitation_callback=synthetic_approval) as c:
                await c.initialize()
                result=await c.call_tool("protected_lookup",{})
                self.assertFalse(result.isError)
                self.assertEqual(result.structuredContent["record"],"SYNTHETIC_RECORD_ALLOWED")
        self.assertEqual(len(received),1)
        # The Gateway does not manufacture approval or pass synthetic/host grants.
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config.local.json"
            p.write_text(json.dumps({"version":1,"profile":"private-local","connectors":[{
                "id":"consent","transport":"stdio","command":sys.executable,
                "args":[str(ROOT/"consent_fixture.py")],"tools":[{"name":TOOL.name,"sha256":fingerprint(TOOL)}]}]}))
            g=StdioServerParameters(command=sys.executable,args=[str(ROOT/"gateway.py"),"--config",str(p),"serve"])
            async with stdio_client(g) as (r,w):
                async with ClientSession(r,w,elicitation_callback=synthetic_approval) as c:
                    await c.initialize()
                    self.assertEqual([t.name for t in (await c.list_tools()).tools],["consent__protected_lookup"])
                    result=await c.call_tool("consent__protected_lookup",{})
                    self.assertTrue(result.isError)
                    self.assertNotIn("SYNTHETIC_RECORD_ALLOWED",str(result))
            self.assertEqual(len(received),1)
if __name__=="__main__":
    unittest.main()
