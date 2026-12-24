"""Meta-MCP Gateway: dynamic server federation, unified routing, and custom tools.

Supports two explicit profiles:
- ``local`` (default): Single-user operator profile supporting ``stdio`` and
  ``streamable-http`` downstream MCP servers and ``template``, ``webhook``, and
  ``command`` custom tools.
- ``store`` (alias ``self-hosted-https``): Safe hosted / OpenAI Store-aligned
  HTTPS profile. Disables ``stdio`` and ``command`` execution, enforces HTTPS +
  SSRF protections, isolates state per tenant/user, and exposes accurate MCP
  tool annotations.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
from urllib.parse import urlsplit

import httpx
import jsonschema
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

log = logging.getLogger("meta-mcp-gateway")

VERSION = "1.0.0-meta"
VALID_PROFILES = {"local", "store", "self-hosted-https"}

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,47}$")
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
TENANT_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")

MAX_SERVERS = 64
MAX_CUSTOM_TOOLS = 128
MAX_TOOLS_PER_SERVER = 256
MAX_ARGS_BYTES = 256_000
MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_TIMEOUT = 20

BLOCKED_META_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
}


class GatewayError(ValueError):
    """Structured error raised for policy, validation, or routing failures."""


def normalize_profile(profile: str) -> str:
    p = (profile or "local").strip().lower()
    if p == "self-hosted-https":
        return "store"
    if p not in VALID_PROFILES:
        raise GatewayError(f"Unsupported profile '{profile}'. Expected one of: local, store, self-hosted-https")
    return p


def is_store_profile(profile: str) -> bool:
    return normalize_profile(profile) == "store"


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_url(
    raw_url: str,
    *,
    require_https: bool = True,
    block_private_ips: bool = True,
    allowed_hosts: set[str] | None = None,
    resolve_dns: bool = True,
) -> str:
    """Validate an outbound URL with optional HTTPS-only and SSRF protections."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise GatewayError("URL must be a non-empty string")
    url = raw_url.strip()
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if require_https and scheme != "https":
        raise GatewayError("Only HTTPS URLs are permitted in this profile")
    if scheme not in ("http", "https"):
        raise GatewayError(f"Unsupported URL scheme '{scheme}'")
    if not parsed.hostname:
        raise GatewayError("URL must include a hostname")
    if parsed.username or parsed.password:
        raise GatewayError("URL userinfo (username:password) is not permitted")
    if parsed.fragment:
        raise GatewayError("URL fragments are not permitted")

    host = parsed.hostname.lower().rstrip(".")
    if allowed_hosts:
        normalized_allow = {h.lower().rstrip(".") for h in allowed_hosts}
        if host not in normalized_allow:
            raise GatewayError(f"Host '{host}' is not in the configured allowed_hosts list")

    if block_private_ips:
        if host in BLOCKED_META_HOSTS or host.endswith(".localhost") or host.endswith(".local"):
            raise GatewayError(f"SSRF protection blocked disallowed hostname '{host}'")
        # Direct IP literal check
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            if _is_disallowed_ip(ip_obj):
                raise GatewayError(f"SSRF protection blocked non-public IP '{host}'")
        elif resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80))
            except socket.gaierror as exc:
                raise GatewayError(f"Could not resolve hostname '{host}': {exc}") from exc
            if not infos:
                raise GatewayError(f"Hostname '{host}' did not resolve to any address")
            for info in infos:
                addr = info[4][0]
                try:
                    resolved = ipaddress.ip_address(addr)
                except ValueError:
                    continue
                if _is_disallowed_ip(resolved):
                    raise GatewayError(
                        f"SSRF protection blocked hostname '{host}' resolving to non-public IP '{addr}'"
                    )
    return url


def _validate_name(value: str, label: str = "identifier") -> str:
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise GatewayError(
            f"Invalid {label} '{value}'. Must match {NAME_RE.pattern}"
        )
    if "__" in value:
        raise GatewayError(f"Invalid {label} '{value}'. Double underscore '__' is reserved for namespacing")
    return value


def _validate_schema(schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise GatewayError("input_schema must be a JSON Schema object with \"type\": \"object\"")
    jsonschema.validators.validator_for(schema).check_schema(schema)
    return schema


def _render_template(template: str, arguments: dict[str, Any], output_format: str = "text") -> Any:
    """Safe declarative template substitution without eval/exec or attribute traversal."""
    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in arguments:
            return ""
        val = arguments[key]
        if isinstance(val, (dict, list)):
            return json.dumps(val, ensure_ascii=False)
        return str(val)

    rendered = TEMPLATE_VAR_RE.sub(replace, template)
    if output_format == "json":
        try:
            return json.loads(rendered)
        except json.JSONDecodeError as exc:
            raise GatewayError(f"Rendered JSON template is invalid JSON: {exc}") from exc
    return rendered


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not TENANT_RE.fullmatch(tenant_id):
        raise GatewayError("Invalid tenant_id")
    digest = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:24]
    safe_prefix = re.sub(r"[^a-zA-Z0-9_-]", "_", tenant_id)[:24]
    return f"{safe_prefix}_{digest}"


def _resolve_headers(server_cfg: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for k, v in (server_cfg.get("headers") or {}).items():
        if isinstance(k, str) and isinstance(v, str):
            headers[k] = v
    token_env = server_cfg.get("token_env")
    if token_env:
        token = os.environ.get(token_env)
        if not token:
            raise GatewayError(f"Required token environment variable '{token_env}' is not set")
        headers.setdefault("Authorization", f"Bearer {token}")
    return headers


def _extract_result_payload(result: types.CallToolResult) -> dict[str, Any]:
    texts = [c.text for c in result.content if isinstance(c, types.TextContent)]
    payload: dict[str, Any] = {
        "isError": bool(result.isError),
        "content": [c.model_dump(mode="json", exclude_none=True) for c in result.content],
    }
    if texts:
        payload["text"] = "\n".join(texts)
    if result.structuredContent is not None:
        payload["structuredContent"] = result.structuredContent
    raw_len = len(json.dumps(payload, ensure_ascii=False))
    if raw_len > MAX_RESPONSE_BYTES:
        raise GatewayError("Downstream tool response exceeded maximum size limit")
    return payload


@dataclass
class ServerRuntime:
    server_id: str
    status: str = "disconnected"
    tools: dict[str, types.Tool] = field(default_factory=dict)
    last_error: str | None = None


class MetaGateway:
    """Dynamic Meta-MCP Gateway supporting both ``local`` and ``store`` profiles."""

    def __init__(
        self,
        *,
        profile: str = "local",
        config_path: Path | None = None,
        state_dir: Path | None = None,
        tenant_id: str = "default",
        allowed_hosts: set[str] | None = None,
        resolve_dns: bool = True,
    ) -> None:
        self.profile = normalize_profile(profile)
        self.tenant_id = tenant_id
        self.allowed_hosts = {h.lower() for h in allowed_hosts} if allowed_hosts else None
        self.resolve_dns = resolve_dns

        if config_path is not None:
            self.config_path = Path(config_path)
        else:
            base = Path(state_dir) if state_dir is not None else Path.home() / ".mcp-gateway"
            if self.profile == "store":
                self.config_path = base / "tenants" / f"{_sanitize_tenant_id(tenant_id)}.json"
            else:
                self.config_path = base / "meta.local.json"

        self.servers: dict[str, dict[str, Any]] = {}
        self.custom_tools: dict[str, dict[str, Any]] = {}
        self.runtime: dict[str, ServerRuntime] = {}
        self._load_config()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _load_config(self) -> None:
        if not self.config_path.exists():
            self.servers = {}
            self.custom_tools = {}
            return
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.servers = dict(raw.get("servers") or {})
        self.custom_tools = dict(raw.get("custom_tools") or {})
        for sid in self.servers:
            self.runtime.setdefault(sid, ServerRuntime(server_id=sid))

    def _save_config(self) -> None:
        data = {
            "version": 2,
            "profile": self.profile,
            "tenant_id": self.tenant_id if self.profile == "store" else "local",
            "servers": self.servers,
            "custom_tools": self.custom_tools,
        }
        _atomic_write_json(self.config_path, data)

    # ------------------------------------------------------------------
    # Child MCP connection helpers
    # ------------------------------------------------------------------
    @asynccontextmanager
    async def _open_session(self, server_cfg: dict[str, Any]):
        transport = server_cfg["transport"]
        timeout = int(server_cfg.get("timeout_seconds", DEFAULT_TIMEOUT))
        if transport == "stdio":
            if is_store_profile(self.profile):
                raise GatewayError("stdio transport is disabled in store/self-hosted-https profile")
            env = os.environ.copy()
            for k, v in (server_cfg.get("env") or {}).items():
                env[str(k)] = str(v)
            params = StdioServerParameters(
                command=server_cfg["command"],
                args=list(server_cfg.get("args") or []),
                env=env,
            )
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=timedelta(seconds=timeout),
                ) as session:
                    await session.initialize()
                    yield session
        elif transport == "streamable-http":
            url = validate_safe_url(
                server_cfg["url"],
                require_https=is_store_profile(self.profile),
                block_private_ips=is_store_profile(self.profile),
                allowed_hosts=self.allowed_hosts,
                resolve_dns=self.resolve_dns,
            )
            headers = _resolve_headers(server_cfg)
            async with httpx.AsyncClient(
                headers=headers,
                timeout=timeout,
                follow_redirects=False,
            ) as http_client:
                async with streamable_http_client(url, http_client=http_client) as (
                    read_stream,
                    write_stream,
                    _,
                ):
                    async with ClientSession(
                        read_stream,
                        write_stream,
                        read_timeout_seconds=timedelta(seconds=timeout),
                    ) as session:
                        await session.initialize()
                        yield session
        else:
            raise GatewayError(f"Unsupported transport '{transport}'")

    async def _discover_server(self, server_id: str) -> ServerRuntime:
        cfg = self.servers.get(server_id)
        if cfg is None:
            raise GatewayError(f"Server '{server_id}' is not registered")
        rt = ServerRuntime(server_id=server_id)
        try:
            async with self._open_session(cfg) as session:
                cursor = None
                tools: dict[str, types.Tool] = {}
                for _ in range(16):
                    resp = await session.list_tools(cursor=cursor)
                    for tool in resp.tools:
                        if len(tools) >= MAX_TOOLS_PER_SERVER:
                            break
                        tools[tool.name] = tool
                    cursor = resp.nextCursor
                    if not cursor:
                        break
                rt.tools = tools
                rt.status = "connected"
                rt.last_error = None
        except Exception as exc:
            rt.status = "error"
            rt.last_error = str(exc)
        self.runtime[server_id] = rt
        return rt

    # ------------------------------------------------------------------
    # Dynamic Server Management
    # ------------------------------------------------------------------
    async def add_server(
        self,
        *,
        server_id: str,
        transport: str,
        url: str | None = None,
        command: str | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        token_env: str | None = None,
        headers: dict[str, str] | None = None,
        prefix: str | None = None,
        timeout_seconds: int = DEFAULT_TIMEOUT,
    ) -> dict[str, Any]:
        sid = _validate_name(server_id, "server id")
        if len(self.servers) >= MAX_SERVERS and sid not in self.servers:
            raise GatewayError(f"Maximum registered servers ({MAX_SERVERS}) reached")

        norm_prefix = _validate_name(prefix, "prefix") if prefix else sid
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 120:
            raise GatewayError("timeout_seconds must be an integer between 1 and 120")

        transport = (transport or "").strip().lower()
        cfg: dict[str, Any] = {
            "id": sid,
            "transport": transport,
            "prefix": norm_prefix,
            "timeout_seconds": timeout_seconds,
        }

        if transport == "stdio":
            if is_store_profile(self.profile):
                raise GatewayError(
                    "stdio transport is disabled in the 'store' (self-hosted-https) profile. "
                    "Use 'streamable-http' with an HTTPS URL."
                )
            if not command or not isinstance(command, str):
                raise GatewayError("stdio transport requires 'command'")
            cmd_args = list(args or [])
            if any(not isinstance(a, str) for a in cmd_args):
                raise GatewayError("args must be a list of strings")
            cfg["command"] = command
            cfg["args"] = cmd_args
            if env:
                if not isinstance(env, dict):
                    raise GatewayError("env must be an object mapping variable names to strings")
                cfg["env"] = {str(k): str(v) for k, v in env.items()}
        elif transport == "streamable-http":
            if not url:
                raise GatewayError("streamable-http transport requires 'url'")
            validated_url = validate_safe_url(
                url,
                require_https=is_store_profile(self.profile),
                block_private_ips=is_store_profile(self.profile),
                allowed_hosts=self.allowed_hosts,
                resolve_dns=self.resolve_dns,
            )
            cfg["url"] = validated_url
            if token_env:
                if not ENV_NAME_RE.fullmatch(token_env):
                    raise GatewayError(f"Invalid token_env variable name '{token_env}'")
                cfg["token_env"] = token_env
            if headers:
                if not isinstance(headers, dict):
                    raise GatewayError("headers must be an object mapping header names to strings")
                cfg["headers"] = {str(k): str(v) for k, v in headers.items()}
        else:
            raise GatewayError(f"Unsupported transport '{transport}'. Use 'stdio' or 'streamable-http'")

        self.servers[sid] = cfg
        self._save_config()
        rt = await self._discover_server(sid)
        return {
            "id": sid,
            "prefix": norm_prefix,
            "transport": transport,
            "status": rt.status,
            "tool_count": len(rt.tools),
            "tools": sorted(rt.tools.keys()),
            "error": rt.last_error,
        }

    async def remove_server(self, server_id: str) -> dict[str, Any]:
        sid = server_id.strip()
        if sid not in self.servers:
            raise GatewayError(f"Server '{sid}' is not registered")
        del self.servers[sid]
        self.runtime.pop(sid, None)
        self._save_config()
        return {"removed": sid, "remaining_servers": len(self.servers)}

    async def list_servers(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for sid in sorted(self.servers):
            cfg = self.servers[sid]
            rt = self.runtime.get(sid) or ServerRuntime(server_id=sid)
            results.append(
                {
                    "id": sid,
                    "prefix": cfg.get("prefix", sid),
                    "transport": cfg["transport"],
                    "target": cfg.get("url") if cfg["transport"] == "streamable-http" else cfg.get("command"),
                    "status": rt.status,
                    "tool_count": len(rt.tools),
                    "last_error": rt.last_error,
                }
            )
        return results

    async def refresh_servers(self, server_id: str | None = None) -> list[dict[str, Any]]:
        if server_id:
            if server_id not in self.servers:
                raise GatewayError(f"Server '{server_id}' is not registered")
            targets = [server_id]
        else:
            targets = sorted(self.servers.keys())

        results = []
        for sid in targets:
            rt = await self._discover_server(sid)
            results.append(
                {
                    "id": sid,
                    "status": rt.status,
                    "tool_count": len(rt.tools),
                    "tools": sorted(rt.tools.keys()),
                    "error": rt.last_error,
                }
            )
        return results

    # ------------------------------------------------------------------
    # Custom User-Defined Tools
    # ------------------------------------------------------------------
    async def create_tool(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler_type: str,
        template: str | None = None,
        output_format: str = "text",
        url: str | None = None,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        token_env: str | None = None,
        command: str | None = None,
        args: list[str] | None = None,
        timeout_seconds: int = DEFAULT_TIMEOUT,
    ) -> dict[str, Any]:
        tname = _validate_name(name, "custom tool name")
        if len(self.custom_tools) >= MAX_CUSTOM_TOOLS and tname not in self.custom_tools:
            raise GatewayError(f"Maximum custom tools ({MAX_CUSTOM_TOOLS}) reached")
        if not isinstance(description, str) or not description.strip():
            raise GatewayError("description must be a non-empty string")
        schema = _validate_schema(input_schema)
        htype = (handler_type or "").strip().lower()
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 120:
            raise GatewayError("timeout_seconds must be an integer between 1 and 120")

        defn: dict[str, Any] = {
            "name": tname,
            "description": description.strip(),
            "input_schema": schema,
            "handler_type": htype,
            "timeout_seconds": timeout_seconds,
        }

        if htype == "template":
            if not isinstance(template, str):
                raise GatewayError("template handler requires 'template' string")
            if output_format not in ("text", "json"):
                raise GatewayError("output_format must be 'text' or 'json'")
            defn["template"] = template
            defn["output_format"] = output_format
        elif htype == "webhook":
            if not url:
                raise GatewayError("webhook handler requires 'url'")
            validated_url = validate_safe_url(
                url,
                require_https=is_store_profile(self.profile),
                block_private_ips=is_store_profile(self.profile),
                allowed_hosts=self.allowed_hosts,
                resolve_dns=self.resolve_dns,
            )
            norm_method = (method or "POST").upper()
            if norm_method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                raise GatewayError(f"Unsupported HTTP method '{norm_method}'")
            defn["url"] = validated_url
            defn["method"] = norm_method
            if token_env:
                if not ENV_NAME_RE.fullmatch(token_env):
                    raise GatewayError(f"Invalid token_env variable name '{token_env}'")
                defn["token_env"] = token_env
            if headers:
                defn["headers"] = {str(k): str(v) for k, v in headers.items()}
        elif htype == "command":
            if is_store_profile(self.profile):
                raise GatewayError(
                    "command custom tools are disabled in the 'store' (self-hosted-https) profile. "
                    "Use 'template' or 'webhook' instead."
                )
            if not command or not isinstance(command, str):
                raise GatewayError("command handler requires 'command'")
            cmd_args = list(args or [])
            if any(not isinstance(a, str) for a in cmd_args):
                raise GatewayError("args must be a list of strings")
            defn["command"] = command
            defn["args"] = cmd_args
        else:
            raise GatewayError(
                f"Unsupported handler_type '{htype}'. Use 'template', 'webhook', or 'command'"
            )

        self.custom_tools[tname] = defn
        self._save_config()
        return {
            "name": tname,
            "namespaced": f"custom__{tname}",
            "handler_type": htype,
            "description": defn["description"],
        }

    async def delete_tool(self, name: str) -> dict[str, Any]:
        tname = name.strip()
        if tname not in self.custom_tools:
            raise GatewayError(f"Custom tool '{tname}' does not exist")
        del self.custom_tools[tname]
        self._save_config()
        return {"deleted": tname, "remaining_custom_tools": len(self.custom_tools)}

    async def list_custom_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": d["name"],
                "namespaced": f"custom__{d['name']}",
                "description": d["description"],
                "handler_type": d["handler_type"],
                "input_schema": d["input_schema"],
            }
            for d in sorted(self.custom_tools.values(), key=lambda x: x["name"])
        ]

    # ------------------------------------------------------------------
    # Unified Listing & Calling
    # ------------------------------------------------------------------
    async def list_all_tools(
        self,
        *,
        server: str | None = None,
        query: str | None = None,
        include_custom: bool = True,
    ) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        entries: list[dict[str, Any]] = []

        if server != "custom":
            for sid in sorted(self.servers):
                if server and server not in (sid, self.servers[sid].get("prefix")):
                    continue
                cfg = self.servers[sid]
                prefix = cfg.get("prefix", sid)
                rt = self.runtime.get(sid)
                if rt is None:
                    continue
                for tname in sorted(rt.tools):
                    t = rt.tools[tname]
                    if q and q not in tname.lower() and q not in (t.description or "").lower() and q not in sid.lower():
                        continue
                    entries.append(
                        {
                            "server": sid,
                            "tool": tname,
                            "namespaced": f"{prefix}__{tname}",
                            "description": t.description or "",
                            "input_schema": t.inputSchema,
                            "annotations": t.annotations.model_dump(mode="json", exclude_none=True)
                            if t.annotations
                            else None,
                            "kind": "downstream",
                        }
                    )

        if include_custom and (server is None or server == "custom"):
            for tname in sorted(self.custom_tools):
                d = self.custom_tools[tname]
                if q and q not in tname.lower() and q not in d["description"].lower() and q != "custom":
                    continue
                entries.append(
                    {
                        "server": "custom",
                        "tool": tname,
                        "namespaced": f"custom__{tname}",
                        "description": d["description"],
                        "input_schema": d["input_schema"],
                        "handler_type": d["handler_type"],
                        "kind": "custom",
                    }
                )
        return entries

    async def _invoke_custom_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        defn = self.custom_tools.get(name)
        if defn is None:
            raise GatewayError(f"Custom tool '{name}' not found")
        jsonschema.validate(instance=arguments, schema=defn["input_schema"])
        htype = defn["handler_type"]
        timeout = int(defn.get("timeout_seconds", DEFAULT_TIMEOUT))

        if htype == "template":
            output = _render_template(defn["template"], arguments, defn.get("output_format", "text"))
            return {"isError": False, "server": "custom", "tool": name, "result": output}

        if htype == "webhook":
            url = validate_safe_url(
                defn["url"],
                require_https=is_store_profile(self.profile),
                block_private_ips=is_store_profile(self.profile),
                allowed_hosts=self.allowed_hosts,
                resolve_dns=self.resolve_dns,
            )
            headers = _resolve_headers(defn)
            method = defn.get("method", "POST").upper()
            async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=False) as client:
                if method in ("GET", "DELETE"):
                    resp = await client.request(method, url, params=arguments)
                else:
                    resp = await client.request(method, url, json=arguments)
            body_text = resp.text[:MAX_RESPONSE_BYTES]
            try:
                body: Any = resp.json()
            except ValueError:
                body = body_text
            return {
                "isError": resp.status_code >= 400,
                "server": "custom",
                "tool": name,
                "status_code": resp.status_code,
                "result": body,
            }

        if htype == "command":
            if is_store_profile(self.profile):
                raise GatewayError("command custom tools are disabled in store profile")
            cmd = [defn["command"], *list(defn.get("args") or [])]
            stdin_data = json.dumps(arguments).encode("utf-8")
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                input=stdin_data,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            stdout_str = proc.stdout.decode("utf-8", errors="replace")[:MAX_RESPONSE_BYTES]
            stderr_str = proc.stderr.decode("utf-8", errors="replace")[:64_000]
            try:
                parsed_out: Any = json.loads(stdout_str) if stdout_str.strip() else ""
            except ValueError:
                parsed_out = stdout_str.strip()
            return {
                "isError": proc.returncode != 0,
                "server": "custom",
                "tool": name,
                "returncode": proc.returncode,
                "result": parsed_out,
                "stderr": stderr_str.strip() if stderr_str.strip() else None,
            }

        raise GatewayError(f"Unsupported custom tool handler_type '{htype}'")

    def _resolve_server_id(self, server_or_prefix: str) -> str | None:
        if server_or_prefix in self.servers:
            return server_or_prefix
        for sid, cfg in self.servers.items():
            if cfg.get("prefix") == server_or_prefix:
                return sid
        return None

    async def invoke_tool(
        self,
        *,
        server: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        args = dict(arguments or {})
        if len(json.dumps(args, ensure_ascii=False).encode("utf-8")) > MAX_ARGS_BYTES:
            raise GatewayError("Tool arguments exceed maximum size limit")

        if server == "custom":
            return await self._invoke_custom_tool(tool, args)

        sid = self._resolve_server_id(server)
        if sid is None:
            raise GatewayError(f"Server '{server}' is not registered")

        cfg = self.servers[sid]
        async with self._open_session(cfg) as session:
            result = await session.call_tool(tool, args)
        payload = _extract_result_payload(result)
        payload["server"] = sid
        payload["tool"] = tool
        return payload

    # ------------------------------------------------------------------
    # MCP Server Surface
    # ------------------------------------------------------------------
    def _meta_tools(self) -> list[types.Tool]:
        return [
            types.Tool(
                name="add_server",
                description=(
                    "Register a downstream MCP server, persist it to config, live-connect, and discover its tools. "
                    + (
                        "In store/self-hosted-https profile, only HTTPS streamable-http servers with SSRF protection are allowed."
                        if is_store_profile(self.profile)
                        else "Supports stdio and streamable-http transports."
                    )
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "Unique server identifier (e.g., github, notes)."},
                        "transport": {
                            "type": "string",
                            "enum": ["streamable-http"] if is_store_profile(self.profile) else ["stdio", "streamable-http"],
                        },
                        "url": {"type": "string", "description": "MCP streamable-http endpoint URL."},
                        "command": {"type": "string", "description": "Executable path/name (local profile stdio only)."},
                        "args": {"type": "array", "items": {"type": "string"}},
                        "env": {"type": "object", "additionalProperties": {"type": "string"}},
                        "token_env": {"type": "string", "description": "Env var holding Bearer token for downstream auth."},
                        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                        "prefix": {"type": "string", "description": "Optional namespace prefix (defaults to id)."},
                        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120},
                    },
                    "required": ["id", "transport"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True
                ),
            ),
            types.Tool(
                name="remove_server",
                description="Remove a registered downstream MCP server from the gateway config.",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False
                ),
            ),
            types.Tool(
                name="list_servers",
                description="List registered downstream MCP servers with transport, status, and discovered tool counts.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
                ),
            ),
            types.Tool(
                name="refresh_servers",
                description="Re-connect and re-discover tools from all registered servers or a single server id.",
                inputSchema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True
                ),
            ),
            types.Tool(
                name="list_tools",
                description="List/search all tools across registered downstream MCP servers and custom tools.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "server": {"type": "string", "description": "Optional server id/prefix or 'custom'."},
                        "query": {"type": "string", "description": "Optional substring filter."},
                        "include_custom": {"type": "boolean", "default": True},
                    },
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
                ),
            ),
            types.Tool(
                name="call_tool",
                description=(
                    "Unified meta-tool: invoke any tool (read-only or read/write) on any registered downstream "
                    "MCP server, or a custom tool using server='custom'."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "server": {"type": "string", "description": "Registered server id/prefix or 'custom'."},
                        "tool": {"type": "string", "description": "Tool name on the target server."},
                        "arguments": {"type": "object", "default": {}},
                    },
                    "required": ["server", "tool"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True
                ),
            ),
            types.Tool(
                name="create_tool",
                description=(
                    "Create a custom persisted tool. "
                    + (
                        "In store/self-hosted-https profile, supports safe 'template' and HTTPS 'webhook' handlers."
                        if is_store_profile(self.profile)
                        else "Supports 'template', 'webhook', and local 'command' handlers."
                    )
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "description": {"type": "string"},
                        "input_schema": {"type": "object"},
                        "handler_type": {
                            "type": "string",
                            "enum": ["template", "webhook"] if is_store_profile(self.profile) else ["template", "webhook", "command"],
                        },
                        "template": {"type": "string", "description": "Safe {{var}} template string."},
                        "output_format": {"type": "string", "enum": ["text", "json"], "default": "text"},
                        "url": {"type": "string", "description": "Webhook URL."},
                        "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                        "token_env": {"type": "string"},
                        "command": {"type": "string", "description": "Local executable (local profile only)."},
                        "args": {"type": "array", "items": {"type": "string"}},
                        "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 120},
                    },
                    "required": ["name", "description", "input_schema", "handler_type"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True
                ),
            ),
            types.Tool(
                name="delete_tool",
                description="Delete a user-defined custom tool from the gateway config.",
                inputSchema={
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"],
                },
                annotations=types.ToolAnnotations(
                    readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False
                ),
            ),
            types.Tool(
                name="list_custom_tools",
                description="List all user-defined custom tools.",
                inputSchema={"type": "object", "properties": {}},
                annotations=types.ToolAnnotations(
                    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
                ),
            ),
        ]

    def build_mcp_server(self) -> Server:
        server = Server(f"meta-mcp-gateway-{self.profile}")

        @server.list_tools()
        async def handle_list_tools() -> list[types.Tool]:
            tools = self._meta_tools()
            # Also expose discovered downstream tools directly as <prefix>__<tool>
            for sid in sorted(self.servers):
                prefix = self.servers[sid].get("prefix", sid)
                rt = self.runtime.get(sid)
                if not rt:
                    continue
                for tname in sorted(rt.tools):
                    t = rt.tools[tname]
                    tools.append(
                        types.Tool(
                            name=f"{prefix}__{tname}",
                            description=f"[{sid}] {t.description or ''}".strip(),
                            inputSchema=t.inputSchema,
                            annotations=t.annotations,
                        )
                    )
            # And custom tools directly as custom__<name>
            for tname in sorted(self.custom_tools):
                d = self.custom_tools[tname]
                tools.append(
                    types.Tool(
                        name=f"custom__{tname}",
                        description=f"[custom/{d['handler_type']}] {d['description']}",
                        inputSchema=d["input_schema"],
                        annotations=types.ToolAnnotations(
                            readOnlyHint=d["handler_type"] == "template",
                            destructiveHint=False,
                            openWorldHint=d["handler_type"] == "webhook",
                        ),
                    )
                )
            return tools

        @server.call_tool()
        async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
            args = dict(arguments or {})
            try:
                if name == "add_server":
                    out = await self.add_server(
                        server_id=args["id"],
                        transport=args["transport"],
                        url=args.get("url"),
                        command=args.get("command"),
                        args=args.get("args"),
                        env=args.get("env"),
                        token_env=args.get("token_env"),
                        headers=args.get("headers"),
                        prefix=args.get("prefix"),
                        timeout_seconds=args.get("timeout_seconds", DEFAULT_TIMEOUT),
                    )
                elif name == "remove_server":
                    out = await self.remove_server(args["id"])
                elif name == "list_servers":
                    out = await self.list_servers()
                elif name == "refresh_servers":
                    out = await self.refresh_servers(args.get("id"))
                elif name == "list_tools":
                    out = await self.list_all_tools(
                        server=args.get("server"),
                        query=args.get("query"),
                        include_custom=bool(args.get("include_custom", True)),
                    )
                elif name == "call_tool":
                    out = await self.invoke_tool(
                        server=args["server"],
                        tool=args["tool"],
                        arguments=args.get("arguments"),
                    )
                elif name == "create_tool":
                    out = await self.create_tool(
                        name=args["name"],
                        description=args["description"],
                        input_schema=args["input_schema"],
                        handler_type=args["handler_type"],
                        template=args.get("template"),
                        output_format=args.get("output_format", "text"),
                        url=args.get("url"),
                        method=args.get("method", "POST"),
                        headers=args.get("headers"),
                        token_env=args.get("token_env"),
                        command=args.get("command"),
                        args=args.get("args"),
                        timeout_seconds=args.get("timeout_seconds", DEFAULT_TIMEOUT),
                    )
                elif name == "delete_tool":
                    out = await self.delete_tool(args["name"])
                elif name == "list_custom_tools":
                    out = await self.list_custom_tools()
                elif "__" in name:
                    prefix, target_tool = name.split("__", 1)
                    out = await self.invoke_tool(server=prefix, tool=target_tool, arguments=args)
                else:
                    raise GatewayError(f"Unknown tool '{name}'")

                is_err = bool(isinstance(out, dict) and out.get("isError"))
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(out, indent=2, ensure_ascii=False))],
                    isError=is_err,
                )
            except Exception as exc:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"error": str(exc)}, indent=2))],
                    isError=True,
                )

        return server


# ----------------------------------------------------------------------
# Hosted / Self-Hosted Streamable HTTP App (OAuth 2.1 + Per-Tenant Isolation)
# ----------------------------------------------------------------------
def _render_legal_page(title: str, body_html: str, publisher_name: str, support_email: str) -> str:
    import html as _html

    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{_html.escape(title)} — Meta-MCP Gateway</title></head>
<body style="font-family:system-ui,sans-serif;max-width:740px;margin:40px auto;padding:0 16px;line-height:1.55;">
  <h1>{_html.escape(title)}</h1>
  {body_html}
  <hr style="margin:32px 0;border:none;border-top:1px solid #e5e7eb;">
  <p style="color:#4b5563;font-size:0.9rem;">
    Publisher: {_html.escape(publisher_name)} &middot; Support: <a href="mailto:{_html.escape(support_email)}">{_html.escape(support_email)}</a>
  </p>
</body>
</html>"""


def create_http_app(
    *,
    profile: str = "store",
    state_dir: Path | None = None,
    allowed_hosts: set[str] | None = None,
    auth_token_env: str | None = "MCP_GATEWAY_AUTH_TOKEN",
    public_base_url: str | None = None,
    oauth_mode: str | None = None,
    oauth_server: Any | None = None,
    publisher_name: str | None = None,
    support_email: str | None = None,
):
    """Build a Starlette ASGI app exposing /healthz, legal pages, OAuth 2.1, and per-tenant /mcp."""
    import contextvars
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
    from starlette.routing import Route

    from oauth_pkce import BuiltinOAuth21Server, ExternalOAuth21Validator, OAuthError

    norm_profile = normalize_profile(profile)
    base_state = Path(state_dir) if state_dir is not None else Path("./data")
    expected_token = os.environ.get(auth_token_env) if auth_token_env else None
    pub_url = (public_base_url or os.environ.get("MCP_GATEWAY_PUBLIC_BASE_URL") or "http://127.0.0.1:8080").rstrip("/")
    mode = (oauth_mode or os.environ.get("MCP_GATEWAY_OAUTH_MODE") or "none").strip().lower()
    pub_name = publisher_name or os.environ.get("MCP_GATEWAY_PUBLISHER_NAME") or "OpenTransformers / Silicon Goddess"
    sup_email = support_email or os.environ.get("MCP_GATEWAY_SUPPORT_EMAIL") or "blingsco@gmail.com"

    active_oauth = oauth_server
    if active_oauth is None and mode == "builtin":
        users_file_env = os.environ.get("MCP_GATEWAY_USERS_FILE", "").strip()
        oauth_state_env = os.environ.get("MCP_GATEWAY_OAUTH_STATE_FILE", "").strip()
        oauth_state_path = Path(oauth_state_env) if oauth_state_env else (base_state / "oauth_state.json")
        active_oauth = BuiltinOAuth21Server(
            public_base_url=pub_url,
            users_file=Path(users_file_env) if users_file_env else None,
            state_file=oauth_state_path,
        )
    elif active_oauth is None and mode == "external":
        issuer = os.environ.get("MCP_GATEWAY_OAUTH_ISSUER", "").strip()
        if not issuer:
            raise GatewayError("MCP_GATEWAY_OAUTH_ISSUER is required when oauth_mode='external'")
        active_oauth = ExternalOAuth21Validator(
            public_base_url=pub_url,
            issuer=issuer,
            jwks_url=os.environ.get("MCP_GATEWAY_OAUTH_JWKS_URL") or None,
            introspection_url=os.environ.get("MCP_GATEWAY_OAUTH_INTROSPECTION_URL") or None,
            introspection_client_id=os.environ.get("MCP_GATEWAY_OAUTH_INTROSPECTION_CLIENT_ID") or None,
            introspection_client_secret=os.environ.get("MCP_GATEWAY_OAUTH_INTROSPECTION_CLIENT_SECRET") or None,
        )

    current_tenant_var: contextvars.ContextVar[str] = contextvars.ContextVar(
        "meta_gateway_tenant_id", default="default"
    )
    tenant_lock = asyncio.Lock()
    tenant_gateways: dict[str, MetaGateway] = {}

    async def _get_tenant_gateway(tenant_id: str) -> MetaGateway:
        async with tenant_lock:
            gw = tenant_gateways.get(tenant_id)
            if gw is None:
                gw = MetaGateway(
                    profile=norm_profile,
                    state_dir=base_state,
                    tenant_id=tenant_id,
                    allowed_hosts=allowed_hosts,
                )
                await gw.refresh_servers()
                tenant_gateways[tenant_id] = gw
            return gw

    # Build a single tenant-aware MCP Server delegating each request to the
    # verified tenant's isolated MetaGateway via contextvars.
    router_server = Server("meta-mcp-gateway")

    @router_server.list_tools()
    async def _tenant_list_tools() -> list[types.Tool]:
        gw = await _get_tenant_gateway(current_tenant_var.get())
        tools = list(gw._meta_tools())
        for sid in sorted(gw.servers):
            prefix = gw.servers[sid].get("prefix", sid)
            rt = gw.runtime.get(sid)
            if not rt:
                continue
            for tname in sorted(rt.tools):
                t = rt.tools[tname]
                tools.append(
                    types.Tool(
                        name=f"{prefix}__{tname}",
                        description=f"[{sid}] {t.description or ''}".strip(),
                        inputSchema=t.inputSchema,
                        annotations=t.annotations,
                    )
                )
        for tname in sorted(gw.custom_tools):
            d = gw.custom_tools[tname]
            tools.append(
                types.Tool(
                    name=f"custom__{tname}",
                    description=f"[custom/{d['handler_type']}] {d['description']}",
                    inputSchema=d["input_schema"],
                    annotations=types.ToolAnnotations(
                        readOnlyHint=d["handler_type"] == "template",
                        destructiveHint=False,
                        openWorldHint=d["handler_type"] == "webhook",
                    ),
                )
            )
        return tools

    @router_server.call_tool()
    async def _tenant_call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        gw = await _get_tenant_gateway(current_tenant_var.get())
        args = arguments or {}
        try:
            if name == "add_server":
                res = await gw.add_server(
                    server_id=args["id"],
                    transport=args["transport"],
                    prefix=args.get("prefix"),
                    command=args.get("command"),
                    args=args.get("args"),
                    env=args.get("env"),
                    url=args.get("url"),
                    headers=args.get("headers"),
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2))],
                    isError=False,
                )
            if name == "remove_server":
                res = await gw.remove_server(args["id"])
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2))],
                    isError=False,
                )
            if name == "list_servers":
                res = await gw.list_servers()
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"servers": res, "count": len(res)}, indent=2))],
                    isError=False,
                )
            if name == "refresh_servers":
                res = await gw.refresh_servers(args.get("id"))
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"refreshed": res}, indent=2))],
                    isError=False,
                )
            if name == "list_tools":
                res = await gw.list_all_tools(server=args.get("server"), query=args.get("query"))
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"tools": res, "count": len(res)}, indent=2))],
                    isError=False,
                )
            if name == "call_tool":
                res = await gw.invoke_tool(
                    tool=args["tool"],
                    arguments=args.get("arguments"),
                    server=args.get("server"),
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2))],
                    isError=bool(res.get("isError", False)),
                )
            if name == "create_tool":
                res = await gw.create_tool(
                    name=args["name"],
                    description=args["description"],
                    handler_type=args["handler_type"],
                    input_schema=args.get("input_schema"),
                    template=args.get("template"),
                    url=args.get("url"),
                    method=args.get("method", "POST"),
                    headers=args.get("headers"),
                    command=args.get("command"),
                    args=args.get("args"),
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2))],
                    isError=False,
                )
            if name == "delete_tool":
                res = await gw.delete_tool(args["name"])
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2))],
                    isError=False,
                )
            if name == "list_custom_tools":
                res = await gw.list_custom_tools()
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps({"custom_tools": res, "count": len(res)}, indent=2))],
                    isError=False,
                )
            if "__" in name:
                prefix, target_tool = name.split("__", 1)
                res = await gw.invoke_tool(server=prefix, tool=target_tool, arguments=args)
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=json.dumps(res, indent=2, ensure_ascii=False))],
                    isError=bool(isinstance(res, dict) and res.get("isError", False)),
                )
            raise GatewayError(f"Unknown tool '{name}'")
        except Exception as exc:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps({"error": str(exc)}, indent=2))],
                isError=True,
            )

    session_manager = StreamableHTTPSessionManager(app=router_server, stateless=True)

    async def healthz(_request):
        return JSONResponse({
            "status": "ok",
            "version": VERSION,
            "profile": norm_profile,
            "oauth_mode": mode if active_oauth is not None else "none",
        })

    async def privacy_page(_request):
        body = """
        <p><strong>Meta-MCP Gateway</strong> is a self-host-first Model Context Protocol gateway.</p>
        <ul>
          <li><strong>Per-tenant isolation:</strong> Each authenticated user subject maps to an isolated configuration file (mode 0600) storing only the MCP server URLs and custom tool definitions that user explicitly registers.</li>
          <li><strong>No data resale or training:</strong> Tool inputs and outputs are forwarded only to the downstream HTTPS MCP servers you explicitly register and are never sold or shared with third-party advertisers.</li>
          <li><strong>Deletion:</strong> You may remove any registered server or custom tool at any time via <code>remove_server</code> / <code>delete_tool</code>, or request full tenant state deletion via the support email below.</li>
        </ul>
        """
        return HTMLResponse(_render_legal_page("Privacy Policy", body, pub_name, sup_email))

    async def terms_page(_request):
        body = """
        <p>By using Meta-MCP Gateway, you agree to connect only HTTPS MCP servers and webhook endpoints that you own or are authorized to access.</p>
        <ul>
          <li><strong>Self-host-first:</strong> The gateway source code is open for local or self-hosted HTTPS deployment under its repository license.</li>
          <li><strong>Security boundaries:</strong> In <code>store</code> / <code>self-hosted-https</code> profile, local command execution and private-network (SSRF) targets are blocked.</li>
          <li><strong>No warranty:</strong> The reference/review endpoint is provided on an as-is basis for evaluation and authorized use.</li>
        </ul>
        """
        return HTMLResponse(_render_legal_page("Terms of Service", body, pub_name, sup_email))

    async def support_page(_request):
        body = """
        <p>Need help deploying Meta-MCP Gateway or reviewing the OpenAI Store integration?</p>
        <ul>
          <li><strong>Documentation &amp; Source:</strong> <a href="https://github.com/Marxist-Leninist/mcp-gateway">github.com/Marxist-Leninist/mcp-gateway</a></li>
          <li><strong>Health Check:</strong> <code>GET /healthz</code></li>
          <li><strong>MCP Endpoint:</strong> <code>POST /mcp</code> (Streamable HTTP)</li>
        </ul>
        """
        return HTMLResponse(_render_legal_page("Support", body, pub_name, sup_email))

    async def oauth_protected_resource(_request):
        if active_oauth is None:
            return JSONResponse({"error": "OAuth is not enabled on this instance"}, status_code=404)
        return JSONResponse(active_oauth.protected_resource_metadata())

    async def oauth_authorization_server(_request):
        if not isinstance(active_oauth, BuiltinOAuth21Server):
            return JSONResponse({"error": "Built-in OAuth authorization server is not enabled"}, status_code=404)
        return JSONResponse(active_oauth.authorization_server_metadata())

    async def oauth_register(request):
        if not isinstance(active_oauth, BuiltinOAuth21Server):
            return JSONResponse({"error": "Dynamic client registration unavailable"}, status_code=404)
        try:
            payload = await request.json()
            result = active_oauth.register_client(payload if isinstance(payload, dict) else {})
            return JSONResponse(result, status_code=201)
        except OAuthError as exc:
            return JSONResponse({"error": exc.error, "error_description": exc.description}, status_code=exc.status_code)

    async def oauth_authorize(request):
        if not isinstance(active_oauth, BuiltinOAuth21Server):
            return JSONResponse({"error": "Built-in OAuth authorization server is not enabled"}, status_code=404)
        if request.method == "GET":
            try:
                validated = active_oauth.validate_authorize_params(dict(request.query_params))
                return HTMLResponse(active_oauth.render_authorize_html(validated))
            except OAuthError as exc:
                return JSONResponse({"error": exc.error, "error_description": exc.description}, status_code=exc.status_code)
        form_data = dict(await request.form())
        form_str = {k: str(v) for k, v in form_data.items()}
        try:
            redirect_url = active_oauth.complete_authorization(form_str)
            return RedirectResponse(url=redirect_url, status_code=302)
        except OAuthError as exc:
            if exc.error == "access_denied":
                try:
                    validated = active_oauth.validate_authorize_params(form_str)
                    return HTMLResponse(
                        active_oauth.render_authorize_html(validated, error_msg=exc.description),
                        status_code=401,
                    )
                except OAuthError:
                    pass
            return JSONResponse({"error": exc.error, "error_description": exc.description}, status_code=exc.status_code)

    async def oauth_token(request):
        if not isinstance(active_oauth, BuiltinOAuth21Server):
            return JSONResponse({"error": "Built-in OAuth token endpoint is not enabled"}, status_code=404)
        ctype = request.headers.get("content-type", "")
        if "application/json" in ctype:
            raw = await request.json()
            form_str = {str(k): str(v) for k, v in (raw.items() if isinstance(raw, dict) else [])}
        else:
            form_data = dict(await request.form())
            form_str = {k: str(v) for k, v in form_data.items()}
        try:
            tokens = active_oauth.exchange_token(form_str)
            return JSONResponse(tokens, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
        except OAuthError as exc:
            return JSONResponse({"error": exc.error, "error_description": exc.description}, status_code=exc.status_code)

    class _MCPASGIApp:
        async def __call__(self, scope, receive, send):
            request = Request(scope, receive=receive)
            tenant_id = "default"
            if active_oauth is not None:
                auth_header = request.headers.get("authorization", "")
                www_auth = f'Bearer resource_metadata="{pub_url}/.well-known/oauth-protected-resource"'
                if not auth_header.startswith("Bearer "):
                    resp = JSONResponse(
                        {"error": "Unauthorized"},
                        status_code=401,
                        headers={"WWW-Authenticate": www_auth},
                    )
                    await resp(scope, receive, send)
                    return
                raw_token = auth_header[7:].strip()
                try:
                    if isinstance(active_oauth, BuiltinOAuth21Server):
                        principal = active_oauth.verify_bearer_token(raw_token)
                    else:
                        principal = await active_oauth.verify_bearer_token(raw_token)
                    tenant_id = principal.subject
                except OAuthError as exc:
                    resp = JSONResponse(
                        {"error": exc.error, "error_description": exc.description},
                        status_code=401,
                        headers={"WWW-Authenticate": www_auth},
                    )
                    await resp(scope, receive, send)
                    return
            elif expected_token:
                auth_header = request.headers.get("authorization", "")
                if auth_header != f"Bearer {expected_token}":
                    resp = JSONResponse({"error": "Unauthorized"}, status_code=401)
                    await resp(scope, receive, send)
                    return

            tok = current_tenant_var.set(tenant_id)
            try:
                await session_manager.handle_request(scope, receive, send)
            finally:
                current_tenant_var.reset(tok)

    @asynccontextmanager
    async def lifespan(_app):
        if active_oauth is None:
            await _get_tenant_gateway("default")
        async with session_manager.run():
            yield
        tenant_gateways.clear()

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/privacy", privacy_page, methods=["GET"]),
        Route("/terms", terms_page, methods=["GET"]),
        Route("/support", support_page, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource", oauth_protected_resource, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", oauth_protected_resource, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", oauth_authorization_server, methods=["GET"]),
        Route("/oauth/register", oauth_register, methods=["POST"]),
        Route("/oauth/authorize", oauth_authorize, methods=["GET", "POST"]),
        Route("/oauth/token", oauth_token, methods=["POST"]),
        Route("/mcp", _MCPASGIApp(), methods=["GET", "POST", "DELETE"]),
    ]
    app = Starlette(routes=routes, lifespan=lifespan)
    return app


async def _serve_stdio(
    profile: str,
    config_path: Path | None,
    state_dir: Path | None,
    allowed_hosts: set[str] | None,
) -> None:
    gw = MetaGateway(
        profile=profile,
        config_path=config_path,
        state_dir=state_dir,
        allowed_hosts=allowed_hosts,
    )
    await gw.refresh_servers()
    server = gw.build_mcp_server()
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(description="Meta-MCP Gateway (local & self-hosted HTTPS/store profiles)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the Meta-MCP Gateway over stdio.")
    p_serve.add_argument("--profile", default="local", choices=sorted(VALID_PROFILES))
    p_serve.add_argument("--config", type=Path, default=None)
    p_serve.add_argument("--state-dir", type=Path, default=None)
    p_serve.add_argument("--allowed-hosts", default="", help="Comma-separated outbound host allowlist.")

    p_http = sub.add_parser("serve-http", help="Run the Streamable HTTP /mcp server (self-host / store).")
    p_http.add_argument("--profile", default="store", choices=sorted(VALID_PROFILES))
    p_http.add_argument("--host", default="127.0.0.1")
    p_http.add_argument("--port", type=int, default=8080)
    p_http.add_argument("--state-dir", type=Path, default=Path("./data"))
    p_http.add_argument("--allowed-hosts", default="", help="Comma-separated outbound host allowlist.")
    p_http.add_argument("--public-base-url", default=None, help="Public HTTPS base URL for OAuth metadata.")
    p_http.add_argument("--oauth-mode", default=None, choices=["none", "builtin", "external"], help="OAuth 2.1 auth mode.")

    args = parser.parse_args()
    allow = {h.strip() for h in args.allowed_hosts.split(",") if h.strip()} or None

    if args.cmd == "serve":
        asyncio.run(_serve_stdio(args.profile, args.config, args.state_dir, allow))
    elif args.cmd == "serve-http":
        import uvicorn

        app = create_http_app(
            profile=args.profile,
            state_dir=args.state_dir,
            allowed_hosts=allow,
            public_base_url=args.public_base_url,
            oauth_mode=args.oauth_mode,
        )
        uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
