"""Conservative local check of a conditional same-service OpenAI template draft.

This is not the OpenAI Portal validator. No connection, resolver or upload.
"""
import re
from urllib.parse import urlsplit
from connection_registry import SCHEMA,RegistryError

def candidate():
    # Reserved example domain; format illustration ONLY, not a live URL.
    return {"$schema":SCHEMA,"mcpServers":{"gateway":{
        "type":"streamable-http","url":"https://demo.gateway.example/private/mcp",
        "extensions":{"com.openai":{
            "urlTemplates":["https://{deployment}.gateway.example/private/mcp"],
            "auth":{"type":"oauth","defaultScopes":["gateway:tools"]}
        }}
    }}}

def verify_conservative_same_service(data,domain="gateway.example",path="/private/mcp"):
    if set(data)!={"$schema","mcpServers"} or data["$schema"]!=SCHEMA or len(data["mcpServers"])!=1:
        raise RegistryError("Exactly one remote template server required")
    s=next(iter(data["mcpServers"].values()))
    if set(s)!={"type","url","extensions"} or s["type"]!="streamable-http":
        raise RegistryError("Only fixed remote service template is allowed")
    ext=s["extensions"]
    if set(ext)!={"com.openai"}:raise RegistryError("Unexpected extension")
    o=ext["com.openai"]
    if set(o)!={"urlTemplates","auth"}:raise RegistryError("Unexpected template fields")
    expected="https://{deployment}."+domain+path
    if o["urlTemplates"]!=[expected] or o["auth"]!={"type":"oauth","defaultScopes":["gateway:tools"]}:
        raise RegistryError("Draft is restricted to one reviewed service format and OAuth")
    u=urlsplit(s["url"])
    pattern=r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\."+re.escape(domain)
    if u.scheme!="https" or not re.fullmatch(pattern,u.netloc) or u.path!=path or u.query or u.fragment or u.username or u.password:
        raise RegistryError("Illustrative URL must match the fixed service template")
    return True
