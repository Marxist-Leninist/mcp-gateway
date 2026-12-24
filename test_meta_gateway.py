"""End-to-end tests for Meta-MCP Gateway (local & store/self-hosted-https profiles)."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from meta_gateway import GatewayError, MetaGateway, create_http_app, validate_safe_url

REPO_DIR = Path(__file__).resolve().parent
CHILD_SCRIPT = str(REPO_DIR / "test_child_server.py")
GATEWAY_SCRIPT = str(REPO_DIR / "meta_gateway.py")


class TestMetaGatewayLocalEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def test_full_local_lifecycle_and_restart_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_path = tmp_path / "meta.local.json"
            state_path = tmp_path / "child_state.json"

            # 1) Launch real Meta-MCP Gateway over stdio (Session 1)
            params = StdioServerParameters(
                command=sys.executable,
                args=[GATEWAY_SCRIPT, "serve", "--profile", "local", "--config", str(cfg_path)],
                env=dict(os.environ),
            )
            async with stdio_client(params) as (r, w):
                async with ClientSession(r, w) as session:
                    await session.initialize()

                    # Verify all core meta-tools are exposed
                    initial_tools = (await session.list_tools()).tools
                    names = {t.name for t in initial_tools}
                    for expected in (
                        "add_server",
                        "remove_server",
                        "list_servers",
                        "refresh_servers",
                        "list_tools",
                        "call_tool",
                        "create_tool",
                        "delete_tool",
                        "list_custom_tools",
                    ):
                        self.assertIn(expected, names)

                    # Dynamically add a stateful read/write child MCP server
                    res = await session.call_tool(
                        "add_server",
                        {
                            "id": "notes",
                            "transport": "stdio",
                            "command": sys.executable,
                            "args": [CHILD_SCRIPT, str(state_path), "notes"],
                            "prefix": "notes",
                        },
                    )
                    self.assertFalse(res.isError, res.content)
                    added = json.loads(res.content[0].text)
                    self.assertEqual(added["status"], "connected")
                    self.assertEqual(added["tool_count"], 5)
                    self.assertIn("kv_set", added["tools"])
                    self.assertIn("counter_inc", added["tools"])

                    # list_servers shows connected server
                    srvs = json.loads((await session.call_tool("list_servers", {})).content[0].text)
                    self.assertEqual(len(srvs), 1)
                    self.assertEqual(srvs[0]["id"], "notes")
                    self.assertEqual(srvs[0]["status"], "connected")

                    # list_tools supports filtering
                    filtered = json.loads(
                        (await session.call_tool("list_tools", {"query": "counter"})).content[0].text
                    )
                    self.assertEqual(len(filtered), 1)
                    self.assertEqual(filtered[0]["namespaced"], "notes__counter_inc")

                    # Call read/write stateful tool via unified call_tool
                    write_res = await session.call_tool(
                        "call_tool",
                        {"server": "notes", "tool": "kv_set", "arguments": {"key": "goal", "value": "ship-v1"}},
                    )
                    self.assertFalse(write_res.isError, write_res.content)
                    write_payload = json.loads(write_res.content[0].text)
                    self.assertEqual(json.loads(write_payload["text"])["value"], "ship-v1")

                    # Call read/write stateful tool via DIRECT namespaced call
                    inc_res = await session.call_tool("notes__counter_inc", {"delta": 3})
                    self.assertFalse(inc_res.isError, inc_res.content)
                    inc_payload = json.loads(inc_res.content[0].text)
                    self.assertEqual(json.loads(inc_payload["text"])["counter"], 3)

                    # Verify kv_get returns written value via direct namespaced call
                    get_res = await session.call_tool("notes__kv_get", {"key": "goal"})
                    self.assertFalse(get_res.isError, get_res.content)
                    self.assertEqual(json.loads(json.loads(get_res.content[0].text)["text"])["value"], "ship-v1")

                    # Create custom declarative template tool
                    ct_res = await session.call_tool(
                        "create_tool",
                        {
                            "name": "greet_json",
                            "description": "Build a greeting JSON object.",
                            "input_schema": {
                                "type": "object",
                                "properties": {"user": {"type": "string"}},
                                "required": ["user"],
                            },
                            "handler_type": "template",
                            "template": '{"hello": "{{user}}", "source": "custom"}',
                            "output_format": "json",
                        },
                    )
                    self.assertFalse(ct_res.isError, ct_res.content)

                    # Create custom local command tool (allowed in local profile)
                    cmd_res = await session.call_tool(
                        "create_tool",
                        {
                            "name": "py_double",
                            "description": "Double a number via local Python script.",
                            "input_schema": {
                                "type": "object",
                                "properties": {"n": {"type": "integer"}},
                                "required": ["n"],
                            },
                            "handler_type": "command",
                            "command": sys.executable,
                            "args": [
                                "-c",
                                "import json,sys; d=json.load(sys.stdin); print(json.dumps({'doubled': d['n']*2}))",
                            ],
                        },
                    )
                    self.assertFalse(cmd_res.isError, cmd_res.content)

                    # Call custom tools via unified call_tool AND direct custom__<name>
                    tpl_out = json.loads(
                        (
                            await session.call_tool(
                                "call_tool",
                                {"server": "custom", "tool": "greet_json", "arguments": {"user": "alex"}},
                            )
                        ).content[0].text
                    )
                    self.assertEqual(tpl_out["result"], {"hello": "alex", "source": "custom"})

                    cmd_out = json.loads((await session.call_tool("custom__py_double", {"n": 21})).content[0].text)
                    self.assertEqual(cmd_out["result"], {"doubled": 42})

                    # list_custom_tools returns both
                    customs = json.loads((await session.call_tool("list_custom_tools", {})).content[0].text)
                    self.assertEqual({c["name"] for c in customs}, {"greet_json", "py_double"})

            # 2) RESTART gateway (Session 2) using the SAME config file and verify persistence!
            async with stdio_client(params) as (r, w):
                async with ClientSession(r, w) as session:
                    await session.initialize()

                    srvs_after = json.loads((await session.call_tool("list_servers", {})).content[0].text)
                    self.assertEqual(len(srvs_after), 1)
                    self.assertEqual(srvs_after[0]["status"], "connected")

                    # Previous stateful data is still readable after restart
                    get_after = json.loads((await session.call_tool("notes__kv_get", {"key": "goal"})).content[0].text)
                    self.assertEqual(json.loads(get_after["text"])["value"], "ship-v1")

                    # Custom tools persisted across restart
                    customs_after = json.loads((await session.call_tool("list_custom_tools", {})).content[0].text)
                    self.assertEqual({c["name"] for c in customs_after}, {"greet_json", "py_double"})

                    # Delete one custom tool
                    del_res = json.loads(
                        (await session.call_tool("delete_tool", {"name": "py_double"})).content[0].text
                    )
                    self.assertEqual(del_res["deleted"], "py_double")

                    # Delete a key on stateful child server
                    del_kv = json.loads(
                        (await session.call_tool("notes__kv_delete", {"key": "goal"})).content[0].text
                    )
                    self.assertTrue(json.loads(del_kv["text"])["deleted"])

                    # Remove server & confirm clean error on subsequent calls
                    rm_res = json.loads((await session.call_tool("remove_server", {"id": "notes"})).content[0].text)
                    self.assertEqual(rm_res["removed"], "notes")

                    missing_err = await session.call_tool(
                        "call_tool", {"server": "notes", "tool": "echo", "arguments": {"text": "hi"}}
                    )
                    self.assertTrue(missing_err.isError)
                    self.assertIn("not registered", missing_err.content[0].text)

                    # Clean error on unknown direct tool
                    unknown_err = await session.call_tool("does_not_exist", {})
                    self.assertTrue(unknown_err.isError)


class TestMetaGatewayStoreProfile(unittest.IsolatedAsyncioTestCase):
    async def test_store_blocks_stdio_and_command_rce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = MetaGateway(profile="store", state_dir=Path(tmp), tenant_id="alice", resolve_dns=False)
            with self.assertRaises(GatewayError):
                await gw.add_server(
                    server_id="bad_stdio",
                    transport="stdio",
                    command=sys.executable,
                    args=["-c", "print('nope')"],
                )
            with self.assertRaises(GatewayError):
                await gw.create_tool(
                    name="bad_cmd",
                    description="Should be blocked in store mode.",
                    input_schema={"type": "object", "properties": {}},
                    handler_type="command",
                    command=sys.executable,
                    args=["-c", "print('nope')"],
                )

    def test_ssrf_and_https_enforcement(self) -> None:
        blocked = [
            "http://example.com/mcp",
            "https://127.0.0.1/mcp",
            "https://localhost/mcp",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/mcp",
            "https://172.16.0.1/mcp",
            "https://192.168.1.10/mcp",
            "https://[::1]/mcp",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://user:pass@example.com/mcp",
            "https://example.com/mcp#frag",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(GatewayError):
                    validate_safe_url(url, require_https=True, block_private_ips=True, resolve_dns=False)

        # Public HTTPS URL passes syntactic SSRF check
        ok = validate_safe_url("https://api.example.com/mcp", require_https=True, block_private_ips=True, resolve_dns=False)
        self.assertEqual(ok, "https://api.example.com/mcp")

        # Allowed-hosts enforcement
        with self.assertRaises(GatewayError):
            validate_safe_url(
                "https://other.example.com/mcp",
                require_https=True,
                block_private_ips=True,
                allowed_hosts={"trusted.example.com"},
                resolve_dns=False,
            )

    async def test_per_tenant_isolation_and_safe_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)
            alice = MetaGateway(profile="store", state_dir=state_dir, tenant_id="alice@example.com", resolve_dns=False)
            bob = MetaGateway(profile="store", state_dir=state_dir, tenant_id="bob@example.com", resolve_dns=False)

            self.assertNotEqual(alice.config_path, bob.config_path)

            await alice.create_tool(
                name="alice_only",
                description="Private template tool for Alice.",
                input_schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
                handler_type="template",
                template="ALICE: {{msg}}",
            )

            # Bob cannot see, call, or delete Alice's tool
            self.assertEqual(await bob.list_custom_tools(), [])
            with self.assertRaises(GatewayError):
                await bob.invoke_tool(server="custom", tool="alice_only", arguments={"msg": "peek"})
            with self.assertRaises(GatewayError):
                await bob.delete_tool("alice_only")

            # Alice's template works safely (no Python eval)
            res = await alice.invoke_tool(
                server="custom", tool="alice_only", arguments={"msg": "{{__import__('os').system('id')}}"}
            )
            self.assertEqual(res["result"], "ALICE: {{__import__('os').system('id')}}")

    def test_accurate_tool_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = MetaGateway(profile="store", state_dir=Path(tmp), tenant_id="reviewer", resolve_dns=False)
            by_name = {t.name: t for t in gw._meta_tools()}

            # Read-only listing tools are marked readOnlyHint=True
            for ro_name in ("list_servers", "list_tools", "list_custom_tools"):
                self.assertTrue(by_name[ro_name].annotations.readOnlyHint)
                self.assertFalse(by_name[ro_name].annotations.destructiveHint)

            # call_tool accurately declares readOnlyHint=False, openWorldHint=True
            self.assertFalse(by_name["call_tool"].annotations.readOnlyHint)
            self.assertTrue(by_name["call_tool"].annotations.openWorldHint)

            # Destructive management tools declare destructiveHint=True
            self.assertTrue(by_name["remove_server"].annotations.destructiveHint)
            self.assertTrue(by_name["delete_tool"].annotations.destructiveHint)

            # Store profile schema restricts transport/handler enums
            self.assertEqual(by_name["add_server"].inputSchema["properties"]["transport"]["enum"], ["streamable-http"])
            self.assertEqual(
                by_name["create_tool"].inputSchema["properties"]["handler_type"]["enum"],
                ["template", "webhook"],
            )

    def test_http_app_healthz_and_auth_gate(self) -> None:
        from starlette.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("MCP_GATEWAY_AUTH_TOKEN")
            os.environ["MCP_GATEWAY_AUTH_TOKEN"] = "test-bearer-placeholder"
            try:
                app = create_http_app(profile="self-hosted-https", state_dir=Path(tmp))
                with TestClient(app) as client:
                    hz = client.get("/healthz")
                    self.assertEqual(hz.status_code, 200)
                    self.assertEqual(hz.json()["profile"], "store")

                    # Unauthenticated /mcp call is rejected
                    unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    self.assertEqual(unauth.status_code, 401)
            finally:
                if old is None:
                    os.environ.pop("MCP_GATEWAY_AUTH_TOKEN", None)
                else:
                    os.environ["MCP_GATEWAY_AUTH_TOKEN"] = old


if __name__ == "__main__":
    unittest.main()
