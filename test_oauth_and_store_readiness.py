"""End-to-end tests for OAuth 2.1 PKCE, per-tenant HTTP /mcp isolation, legal pages,
external JWKS validation, synthetic downstream server, and plugin manifest renderer.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from meta_gateway import create_http_app
from oauth_pkce import (
    BuiltinOAuth21Server,
    ExternalOAuth21Validator,
    compute_pkce_s256,
    hash_password,
)
from scripts.render_plugin_manifest import render_manifest, validate_public_https_base_url
from synthetic_downstream_server import create_synthetic_app


def _mcp_post(client: TestClient, payload: dict, token: str | None = None):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", json=payload, headers=headers)


def _extract_mcp_json(resp) -> dict:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for line in resp.text.splitlines():
            if line.startswith("data: "):
                return json.loads(line[6:])
        raise AssertionError(f"No SSE data line in response: {resp.text}")
    return resp.json()


class TestOAuth21AndTenantIsolation(unittest.TestCase):
    def _do_pkce_login(
        self,
        client: TestClient,
        *,
        client_id: str,
        redirect_uri: str,
        username: str,
        password: str,
        verifier: str,
    ) -> dict:
        challenge = compute_pkce_s256(verifier)
        r_get = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "state": "xyz123",
            },
        )
        self.assertEqual(r_get.status_code, 200)
        m = re.search(r'name="csrf_token" value="([^"]+)"', r_get.text)
        self.assertIsNotNone(m, "CSRF token missing from authorize form")
        csrf_token = m.group(1)

        r_post = client.post(
            "/oauth/authorize",
            data={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "state": "xyz123",
                "resource": "https://meta-mcp.example.test/mcp",
                "csrf_token": csrf_token,
                "username": username,
                "password": password,
            },
            follow_redirects=False,
        )
        self.assertEqual(r_post.status_code, 302)
        loc = r_post.headers["location"]
        qs = parse_qs(urlparse(loc).query)
        self.assertEqual(qs["state"][0], "xyz123")
        code = qs["code"][0]

        # Wrong verifier must fail
        r_bad = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code": code,
                "code_verifier": "wrong-verifier-value-that-does-not-match-0123456789",
            },
        )
        self.assertEqual(r_bad.status_code, 400)
        # Note: failed code_verifier already burned the single-use code, so re-authorize
        r_get2 = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "state": "xyz456",
            },
        )
        csrf2 = re.search(r'name="csrf_token" value="([^"]+)"', r_get2.text).group(1)
        r_post2 = client.post(
            "/oauth/authorize",
            data={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "state": "xyz456",
                "resource": "https://meta-mcp.example.test/mcp",
                "csrf_token": csrf2,
                "username": username,
                "password": password,
            },
            follow_redirects=False,
        )
        code2 = parse_qs(urlparse(r_post2.headers["location"]).query)["code"][0]

        r_tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code": code2,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(r_tok.status_code, 200)
        tokens = r_tok.json()
        self.assertEqual(tokens["token_type"], "Bearer")
        self.assertIn("access_token", tokens)
        self.assertIn("refresh_token", tokens)

        # Replay of authorization code must fail
        r_replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code": code2,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(r_replay.status_code, 400)
        return tokens

    def test_builtin_oauth21_pkce_and_per_tenant_http_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            oauth = BuiltinOAuth21Server(
                public_base_url="https://meta-mcp.example.test",
                signing_secret="test-signing-secret-at-least-32-bytes-long!!",
                users={
                    "alice": hash_password("alice-pass-123", iterations=10_000),
                    "bob": hash_password("bob-pass-456", iterations=10_000),
                },
            )
            app = create_http_app(
                profile="store",
                state_dir=Path(tmp),
                auth_token_env=None,
                public_base_url="https://meta-mcp.example.test",
                oauth_mode="builtin",
                oauth_server=oauth,
            )
            with TestClient(app) as client:
                # 1. RFC 9728 & RFC 8414 metadata
                r_prm = client.get("/.well-known/oauth-protected-resource")
                self.assertEqual(r_prm.status_code, 200)
                self.assertEqual(r_prm.json()["resource"], "https://meta-mcp.example.test/mcp")

                r_as = client.get("/.well-known/oauth-authorization-server")
                self.assertEqual(r_as.status_code, 200)
                self.assertEqual(r_as.json()["code_challenge_methods_supported"], ["S256"])

                # 2. Unauthenticated /mcp returns 401 with WWW-Authenticate resource_metadata
                r_unauth = _mcp_post(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                self.assertEqual(r_unauth.status_code, 401)
                self.assertIn("resource_metadata=", r_unauth.headers.get("www-authenticate", ""))

                # 3. Dynamic Client Registration (rejects plain http non-loopback)
                r_bad_reg = client.post(
                    "/oauth/register",
                    json={"client_name": "Bad", "redirect_uris": ["http://evil.example/cb"]},
                )
                self.assertEqual(r_bad_reg.status_code, 400)

                r_reg = client.post(
                    "/oauth/register",
                    json={
                        "client_name": "ChatGPT Reviewer",
                        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                    },
                )
                self.assertEqual(r_reg.status_code, 201)
                client_id = r_reg.json()["client_id"]
                redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect"

                # 4. PKCE plain method must be rejected
                r_plain = client.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "code_challenge": "a" * 48,
                        "code_challenge_method": "plain",
                    },
                )
                self.assertEqual(r_plain.status_code, 400)

                # 5. Alice & Bob complete full PKCE S256 login
                alice_tokens = self._do_pkce_login(
                    client,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    username="alice",
                    password="alice-pass-123",
                    verifier="alice-super-secret-pkce-verifier-string-0123456789",
                )
                bob_tokens = self._do_pkce_login(
                    client,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                    username="bob",
                    password="bob-pass-456",
                    verifier="bob-super-secret-pkce-verifier-string-9876543210",
                )

                # 6. Refresh token rotation works and old refresh token is revoked
                r_ref = client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": client_id,
                        "refresh_token": alice_tokens["refresh_token"],
                    },
                )
                self.assertEqual(r_ref.status_code, 200)
                alice_access = r_ref.json()["access_token"]
                r_ref_old = client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": client_id,
                        "refresh_token": alice_tokens["refresh_token"],
                    },
                )
                self.assertEqual(r_ref_old.status_code, 400)

                # 7. Alice creates a custom tool over HTTP /mcp
                r_create = _mcp_post(
                    client,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "create_tool",
                            "arguments": {
                                "name": "alice_greeter",
                                "description": "Alice-only greeting tool",
                                "handler_type": "template",
                                "template": "Hello from Alice to {{who}}!",
                                "input_schema": {
                                    "type": "object",
                                    "properties": {"who": {"type": "string"}},
                                    "required": ["who"],
                                },
                            },
                        },
                    },
                    token=alice_access,
                )
                self.assertEqual(r_create.status_code, 200)
                create_body = _extract_mcp_json(r_create)
                self.assertFalse(create_body["result"]["isError"])

                # 8. Bob calls list_custom_tools over HTTP /mcp and MUST see 0 tools
                r_bob_list = _mcp_post(
                    client,
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "list_custom_tools", "arguments": {}},
                    },
                    token=bob_tokens["access_token"],
                )
                self.assertEqual(r_bob_list.status_code, 200)
                bob_data = json.loads(_extract_mcp_json(r_bob_list)["result"]["content"][0]["text"])
                self.assertEqual(bob_data["count"], 0)

                # 9. Alice calls list_custom_tools and sees her tool
                r_alice_list = _mcp_post(
                    client,
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "list_custom_tools", "arguments": {}},
                    },
                    token=alice_access,
                )
                alice_data = json.loads(_extract_mcp_json(r_alice_list)["result"]["content"][0]["text"])
                self.assertEqual(alice_data["count"], 1)
                self.assertEqual(alice_data["custom_tools"][0]["name"], "alice_greeter")

                # 10. Built-in legal/support pages return 200
                for path in ("/privacy", "/terms", "/support"):
                    r_page = client.get(path)
                    self.assertEqual(r_page.status_code, 200)
                    self.assertIn("Meta-MCP Gateway", r_page.text)

    def test_external_rs256_jwt_validation_and_audience_binding(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        validator = ExternalOAuth21Validator(
            public_base_url="https://meta-mcp.example.test",
            issuer="https://idp.example.test",
            static_public_key=public_pem,
            algorithms=["RS256"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            app = create_http_app(
                profile="store",
                state_dir=Path(tmp),
                auth_token_env=None,
                public_base_url="https://meta-mcp.example.test",
                oauth_mode="external",
                oauth_server=validator,
            )
            with TestClient(app) as client:
                import time

                good_jwt = jwt.encode(
                    {
                        "iss": "https://idp.example.test",
                        "sub": "ext-user-42",
                        "aud": "https://meta-mcp.example.test/mcp",
                        "exp": int(time.time()) + 300,
                    },
                    private_key,
                    algorithm="RS256",
                )
                wrong_aud_jwt = jwt.encode(
                    {
                        "iss": "https://idp.example.test",
                        "sub": "ext-user-42",
                        "aud": "https://other-service.example.test/mcp",
                        "exp": int(time.time()) + 300,
                    },
                    private_key,
                    algorithm="RS256",
                )
                r_bad = _mcp_post(
                    client,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    token=wrong_aud_jwt,
                )
                self.assertEqual(r_bad.status_code, 401)

                r_good = _mcp_post(
                    client,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    token=good_jwt,
                )
                self.assertEqual(r_good.status_code, 200)
                body = _extract_mcp_json(r_good)
                tool_names = {t["name"] for t in body["result"]["tools"]}
                self.assertIn("add_server", tool_names)

    def test_http_direct_namespaced_custom_tool_and_unknown_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            users_file = Path(tmp) / "users.json"
            users_file.write_text(json.dumps({"alice": hash_password("alice-pass")}), encoding="utf-8")
            import os
            old_secret = os.environ.get("MCP_GATEWAY_OAUTH_SIGNING_SECRET")
            old_users = os.environ.get("MCP_GATEWAY_USERS_FILE")
            os.environ["MCP_GATEWAY_OAUTH_SIGNING_SECRET"] = "test-direct-dispatch-secret-0123456789abcdef"
            os.environ["MCP_GATEWAY_USERS_FILE"] = str(users_file)
            try:
                app = create_http_app(
                    profile="store",
                    state_dir=Path(tmp) / "state",
                    public_base_url="https://meta-mcp.example.test",
                    oauth_mode="builtin",
                )
                with TestClient(app) as client:
                    redir = "https://chatgpt.com/connector_platform_oauth_redirect"
                    reg = client.post("/oauth/register", json={"client_name": "DirectTest", "redirect_uris": [redir]})
                    self.assertIn(reg.status_code, (200, 201))
                    cid = reg.json()["client_id"]
                    tok = self._do_pkce_login(
                        client,
                        client_id=cid,
                        redirect_uri=redir,
                        username="alice",
                        password="alice-pass",
                        verifier="direct-namespaced-verifier-0123456789abcdef",
                    )["access_token"]

                    r_create = _mcp_post(
                        client,
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "create_tool",
                                "arguments": {
                                    "name": "hi",
                                    "description": "Direct custom greeting",
                                    "handler_type": "template",
                                    "template": "Hi {{name}}!",
                                    "input_schema": {
                                        "type": "object",
                                        "properties": {"name": {"type": "string"}},
                                        "required": ["name"],
                                    },
                                },
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(r_create.status_code, 200)
                    self.assertFalse(_extract_mcp_json(r_create)["result"]["isError"])

                    # Direct namespaced call custom__hi must succeed over HTTP /mcp
                    r_direct = _mcp_post(
                        client,
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "custom__hi", "arguments": {"name": "Scott"}},
                        },
                        token=tok,
                    )
                    self.assertEqual(r_direct.status_code, 200)
                    d_res = _extract_mcp_json(r_direct)["result"]
                    self.assertFalse(d_res["isError"], d_res)
                    self.assertIn("Hi Scott!", d_res["content"][0]["text"])

                    # Unknown non-namespaced tool must return clean error
                    r_unk = _mcp_post(
                        client,
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "no_such_tool", "arguments": {}},
                        },
                        token=tok,
                    )
                    self.assertEqual(r_unk.status_code, 200)
                    u_res = _extract_mcp_json(r_unk)["result"]
                    self.assertTrue(u_res["isError"])
                    self.assertIn("Unknown tool", u_res["content"][0]["text"])
            finally:
                if old_secret is None:
                    os.environ.pop("MCP_GATEWAY_OAUTH_SIGNING_SECRET", None)
                else:
                    os.environ["MCP_GATEWAY_OAUTH_SIGNING_SECRET"] = old_secret
                if old_users is None:
                    os.environ.pop("MCP_GATEWAY_USERS_FILE", None)
                else:
                    os.environ["MCP_GATEWAY_USERS_FILE"] = old_users

    def test_oauth_clients_and_refresh_tokens_persist_across_restart_hashed(self):
        import os
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            users_file = Path(tmp) / "users.json"
            users_file.write_text(json.dumps({"alice": hash_password("alice-pass")}), encoding="utf-8")
            old_secret = os.environ.get("MCP_GATEWAY_OAUTH_SIGNING_SECRET")
            old_users = os.environ.get("MCP_GATEWAY_USERS_FILE")
            os.environ["MCP_GATEWAY_OAUTH_SIGNING_SECRET"] = "restart-persist-signing-secret-0123456789abcdef"
            os.environ["MCP_GATEWAY_USERS_FILE"] = str(users_file)
            try:
                redir = "https://chatgpt.com/connector_platform_oauth_redirect"
                app1 = create_http_app(
                    profile="store",
                    state_dir=state_dir,
                    public_base_url="https://meta-mcp.example.test",
                    oauth_mode="builtin",
                )
                with TestClient(app1) as c1:
                    r_pub = c1.post("/oauth/register", json={"client_name": "RestartPub", "redirect_uris": [redir]})
                    self.assertIn(r_pub.status_code, (200, 201))
                    pub_cid = r_pub.json()["client_id"]

                    r_conf = c1.post(
                        "/oauth/register",
                        json={
                            "client_name": "RestartConf",
                            "redirect_uris": [redir],
                            "token_endpoint_auth_method": "client_secret_post",
                        },
                    )
                    self.assertIn(r_conf.status_code, (200, 201))
                    conf_cid = r_conf.json()["client_id"]
                    conf_secret = r_conf.json()["client_secret"]

                    toks1 = self._do_pkce_login(
                        c1,
                        client_id=pub_cid,
                        redirect_uri=redir,
                        username="alice",
                        password="alice-pass",
                        verifier="restart-persist-pkce-verifier-0123456789abcdef",
                    )
                    rt1 = toks1["refresh_token"]

                state_file = state_dir / "oauth_state.json"
                self.assertTrue(state_file.exists())
                self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
                raw_disk = state_file.read_text(encoding="utf-8")
                self.assertNotIn(rt1, raw_disk, "Plaintext refresh token leaked to disk!")
                self.assertNotIn(conf_secret, raw_disk, "Plaintext client_secret leaked to disk!")
                self.assertIn(pub_cid, raw_disk)
                self.assertIn(conf_cid, raw_disk)

                app2 = create_http_app(
                    profile="store",
                    state_dir=state_dir,
                    public_base_url="https://meta-mcp.example.test",
                    oauth_mode="builtin",
                )
                with TestClient(app2) as c2:
                    r_ref = c2.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "client_id": pub_cid, "refresh_token": rt1},
                    )
                    self.assertEqual(r_ref.status_code, 200, r_ref.text)
                    toks2 = r_ref.json()
                    self.assertNotEqual(toks2["refresh_token"], rt1)

                    r_ref_old = c2.post(
                        "/oauth/token",
                        data={"grant_type": "refresh_token", "client_id": pub_cid, "refresh_token": rt1},
                    )
                    self.assertEqual(r_ref_old.status_code, 400)

                    r_mcp = _mcp_post(
                        c2,
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        token=toks2["access_token"],
                    )
                    self.assertEqual(r_mcp.status_code, 200)
                    self.assertIn("result", _extract_mcp_json(r_mcp))

                    r_bad_sec = c2.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "client_id": conf_cid,
                            "client_secret": "wrong-secret",
                            "refresh_token": "anything",
                        },
                    )
                    self.assertEqual(r_bad_sec.status_code, 401)
                    r_ok_sec = c2.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "client_id": conf_cid,
                            "client_secret": conf_secret,
                            "refresh_token": "nonexistent-rt",
                        },
                    )
                    self.assertEqual(r_ok_sec.status_code, 400)

                app3 = create_http_app(
                    profile="store",
                    state_dir=state_dir,
                    public_base_url="https://meta-mcp.example.test",
                    oauth_mode="builtin",
                )
                with TestClient(app3) as c3:
                    self.assertEqual(
                        c3.post(
                            "/oauth/token",
                            data={"grant_type": "refresh_token", "client_id": pub_cid, "refresh_token": rt1},
                        ).status_code,
                        400,
                    )
                    self.assertEqual(
                        c3.post(
                            "/oauth/token",
                            data={"grant_type": "refresh_token", "client_id": pub_cid, "refresh_token": toks2["refresh_token"]},
                        ).status_code,
                        200,
                    )
            finally:
                if old_secret is None:
                    os.environ.pop("MCP_GATEWAY_OAUTH_SIGNING_SECRET", None)
                else:
                    os.environ["MCP_GATEWAY_OAUTH_SIGNING_SECRET"] = old_secret
                if old_users is None:
                    os.environ.pop("MCP_GATEWAY_USERS_FILE", None)
                else:
                    os.environ["MCP_GATEWAY_USERS_FILE"] = old_users

    def test_oauth_client_cap_evicts_oldest(self):
        with tempfile.TemporaryDirectory() as tmp:
            sf = Path(tmp) / "oauth_state.json"
            srv = BuiltinOAuth21Server(
                public_base_url="https://meta-mcp.example.test",
                signing_secret="cap-test-secret-0123456789abcdef",
                state_file=sf,
                max_clients=3,
            )
            ids = []
            for i in range(5):
                rec = srv.register_client({"client_name": f"c{i}", "redirect_uris": ["https://chatgpt.com/cb"]})
                srv._clients[rec["client_id"]]["client_id_issued_at"] = 1000 + i
                ids.append(rec["client_id"])
            with srv._state_lock:
                srv._save_state_locked()
            self.assertEqual(len(srv._clients), 3)
            self.assertNotIn(ids[0], srv._clients)
            self.assertNotIn(ids[1], srv._clients)
            self.assertIn(ids[4], srv._clients)


class TestSyntheticDownstreamAndManifest(unittest.TestCase):
    def test_synthetic_downstream_server(self):
        app = create_synthetic_app()
        with TestClient(app) as client:
            r_h = client.get("/healthz")
            self.assertEqual(r_h.status_code, 200)
            self.assertEqual(r_h.json()["status"], "ok")

            r_lookup = _mcp_post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "lookup_item", "arguments": {"item_id": "widget-001"}},
                },
            )
            self.assertEqual(r_lookup.status_code, 200)
            item = json.loads(_extract_mcp_json(r_lookup)["result"]["content"][0]["text"])
            self.assertEqual(item["name"], "Synthetic Telemetry Sensor")

            r_write = _mcp_post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "upsert_note", "arguments": {"key": "review", "value": "passed"}},
                },
            )
            self.assertEqual(r_write.status_code, 200)

            r_read = _mcp_post(
                client,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_note", "arguments": {"key": "review"}},
                },
            )
            note = json.loads(_extract_mcp_json(r_read)["result"]["content"][0]["text"])
            self.assertEqual(note["value"], "passed")

    def test_manifest_renderer_validation(self):
        with self.assertRaises(ValueError):
            validate_public_https_base_url("http://meta-mcp.opentransformers.dynv6.net")
        with self.assertRaises(ValueError):
            validate_public_https_base_url("https://YOUR-GATEWAY-DOMAIN.example")
        with self.assertRaises(ValueError):
            validate_public_https_base_url("https://127.0.0.1")

        rendered = render_manifest(
            template_path=Path("openai-plugin.template.json"),
            base_url="https://meta-mcp.opentransformers.dynv6.net",
            publisher_name="OpenTransformers / Silicon Goddess",
            support_email="blingsco@gmail.com",
        )
        ext = rendered["extensions"]["com.openai"]
        self.assertNotIn("mcpEndpointPlaceholder", ext)
        self.assertEqual(ext["mcpEndpoint"], "https://meta-mcp.opentransformers.dynv6.net/mcp")
        self.assertEqual(ext["publisher"]["privacyPolicyUrl"], "https://meta-mcp.opentransformers.dynv6.net/privacy")
        self.assertEqual(ext["publisher"]["termsOfServiceUrl"], "https://meta-mcp.opentransformers.dynv6.net/terms")
        self.assertEqual(ext["publisher"]["supportUrl"], "https://meta-mcp.opentransformers.dynv6.net/support")


if __name__ == "__main__":
    unittest.main()
