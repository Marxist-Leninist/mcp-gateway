#!/usr/bin/env python3
"""Render and validate plugin.json from openai-plugin.template.json for a live HTTPS deployment."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlparse


def validate_public_https_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"base-url must be a public https:// URL (got: {base_url!r})")
    host = parsed.hostname.lower()
    if host in {"localhost", "example.com", "your-gateway-domain.example"} or host.endswith(".example") or host.endswith(".local"):
        raise ValueError(f"Refusing placeholder or local hostname: {host!r}")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"Refusing non-public IP address: {host!r}")
    except ValueError as exc:
        if "Refusing non-public IP" in str(exc):
            raise
    return cleaned


def render_manifest(
    *,
    template_path: Path,
    base_url: str,
    publisher_name: str,
    support_email: str,
    homepage_url: str | None = None,
) -> dict:
    base = validate_public_https_base_url(base_url)
    data = json.loads(template_path.read_text(encoding="utf-8"))
    ext = data.setdefault("extensions", {}).setdefault("com.openai", {})
    ext.pop("mcpEndpointPlaceholder", None)
    ext["mcpEndpoint"] = f"{base}/mcp"
    ext["oauthProtectedResourceMetadataUrl"] = f"{base}/.well-known/oauth-protected-resource"
    ext["publisher"] = {
        "name": publisher_name.strip(),
        "supportEmail": support_email.strip(),
        "homepageUrl": (homepage_url or base).strip(),
        "privacyPolicyUrl": f"{base}/privacy",
        "termsOfServiceUrl": f"{base}/terms",
        "supportUrl": f"{base}/support",
    }
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description="Render plugin.json for a verified live HTTPS Meta-MCP Gateway.")
    parser.add_argument("--template", type=Path, default=Path("openai-plugin.template.json"))
    parser.add_argument("--output", type=Path, default=Path("plugin.json"))
    parser.add_argument("--base-url", required=True, help="Live public HTTPS base URL (e.g. https://meta-mcp.opentransformers.dynv6.net)")
    parser.add_argument("--publisher-name", default="OpenTransformers / Silicon Goddess")
    parser.add_argument("--support-email", default="blingsco@gmail.com")
    parser.add_argument("--homepage-url", default="https://github.com/Marxist-Leninist/mcp-gateway")
    args = parser.parse_args()

    rendered = render_manifest(
        template_path=args.template,
        base_url=args.base_url,
        publisher_name=args.publisher_name,
        support_email=args.support_email,
        homepage_url=args.homepage_url,
    )
    args.output.write_text(json.dumps(rendered, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote validated manifest to {args.output}")


if __name__ == "__main__":
    main()
