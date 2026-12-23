"""Local BYO MCP connection planning. No network, no proxy, no credential storage.

POSIX-only private user registry. Exported plans are explicit metadata reviewed
by the local user; they do not add apps to any host, grant permissions, or act.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit,unquote
import sys

NAME=re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")
PIN=re.compile(r"[a-f0-9]{64}\Z")
TOKEN_VAR=re.compile(r"MCP_GATEWAY_TOKEN_[A-Z0-9_]{1,44}\Z")
SCHEMA="https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
MAX_FILE=512_000
MAX_CONNECTIONS=16
MAX_TOOLS=128

class RegistryError(ValueError): pass

def no_duplicates(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise RegistryError("Duplicate JSON field")
        d[k]=v
    return d

def checked_name(value):
    if not isinstance(value,str) or not NAME.fullmatch(value) or "__" in value:
        raise RegistryError("Use a unique simple connection ID; no double underscores")
    return value

def validate_url(url,scope):
    if scope not in ("remote","private-network"):
        raise RegistryError("Set the endpoint scope explicitly")
    if (not isinstance(url,str) or len(url)>1024 or any(ord(c)<33 or ord(c)==127 for c in url)
            or "\\" in url or not url.isascii()):
        raise RegistryError("Use a clean ASCII HTTPS URL without whitespace")
    try:u=urlsplit(url);host=u.hostname;port=u.port
    except ValueError as e:raise RegistryError("Malformed HTTPS endpoint") from e
    if (u.scheme!="https" or not host or u.username is not None or u.password is not None
            or "?" in url or "#" in url or "%" in host or u.netloc.endswith(":")):
        raise RegistryError("HTTPS endpoint must not include credentials, query, or fragment")
    if port is not None and not 1<=port<=65535:
        raise RegistryError("Invalid endpoint port")
    if not u.path.startswith("/") or u.path=="/" or u.path.startswith("//"):
        raise RegistryError("Provide the exact MCP endpoint path")
    if re.search(r"%(?![0-9a-fA-F]{2})|%2f|%5c|%25|%3f|%23",u.path,re.I):
        raise RegistryError("Ambiguous percent-encoded path")
    decoded=unquote(u.path)
    if any(ord(c)<32 or ord(c)==127 for c in decoded) or "\\" in decoded or any(p in (".","..") for p in decoded.split("/")):
        raise RegistryError("Ambiguous or unsafe path")
    try:ip=ipaddress.ip_address(host)
    except ValueError:ip=None
    if ip:
        if ip.is_unspecified or ip.is_link_local or ip.is_multicast or (ip.is_reserved and not ip.is_loopback) or getattr(ip,"ipv4_mapped",None):
            raise RegistryError("Unsafe literal destination is not supported")
        if scope=="remote" and not ip.is_global:
            raise RegistryError("Nonpublic IP requires explicit private-network scope")
    else:
        if host.endswith(".") or len(host)>253 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",x) for x in host.split(".")):
            raise RegistryError("Invalid or ambiguous host name")
        # Reject noncanonical numeric IPv4 encodings and malformed all-numeric names.
        if all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-fA-F]+)",x) for x in host.split(".")):
            raise RegistryError("Use canonical IP notation")
        if scope=="remote" and ("." not in host or host=="localhost" or host.endswith((".local",".internal",".localhost",".lan"))):
            raise RegistryError("Local names require explicit private-network scope")
    # Syntactic only. Never resolve, fetch, check or authorize a destination here.
    return url

def validate_entry(e):
    if not isinstance(e,dict) or not {"id","url","scope","auth","tools"}<=set(e)<={"id","url","scope","auth","token_env","ca_file","tools"}:
        raise RegistryError("Invalid connection metadata; raw credentials are never accepted")
    checked_name(e["id"]);validate_url(e["url"],e["scope"])
    if e["auth"] not in ("none","oauth","api-key"):
        raise RegistryError("Use none, oauth, or api-key as a host setup hint")
    if "token_env" in e:
        if e["auth"]=="none" or not isinstance(e["token_env"],str) or not TOKEN_VAR.fullmatch(e["token_env"]):
            raise RegistryError("Use a dedicated MCP_GATEWAY_TOKEN_* variable, not a credential")
    if "ca_file" in e:
        if not isinstance(e["ca_file"],str) or not Path(e["ca_file"]).is_absolute() or not Path(e["ca_file"]).is_file():
            raise RegistryError("Private CA metadata must point to an existing absolute local file")
    if not isinstance(e["tools"],list) or len(e["tools"])>MAX_TOOLS:raise RegistryError("Invalid approved tool list")
    names=set()
    for t in e["tools"]:
        if not isinstance(t,dict) or set(t)!={"name","sha256"} or not isinstance(t["name"],str) or not NAME.fullmatch(t["name"]) or not isinstance(t["sha256"],str) or not PIN.fullmatch(t["sha256"]):
            raise RegistryError("Each tool requires its reviewed exact name and SHA-256 fingerprint")
        if t["name"] in names or len(e["id"]+"__"+t["name"])>64:raise RegistryError("Duplicate or oversized qualified tool")
        names.add(t["name"])
    return e

class Registry:
    """OS-principal-owned private file, no shared server or arbitrary acting client."""
    def __init__(self,path):
        self.path=Path(path).expanduser().absolute()
        self.parent=self.path.parent
        self.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
        st=self.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
            raise RegistryError("Registry directory must be owner-only, owned by this OS user, not a symlink")
        self.lock=self.parent/(self.path.name+".lock")
    @staticmethod
    def check_file(st):
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)&0o077:
            raise RegistryError("Registry and lock files must be private owner-owned regular files")
    def _load(self):
        try:fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW)
        except FileNotFoundError:return []
        except OSError as e:raise RegistryError("Registry cannot be opened safely") from e
        with os.fdopen(fd,"r",encoding="utf-8") as f:
            st=os.fstat(f.fileno()); self.check_file(st)
            if st.st_size>MAX_FILE:raise RegistryError("Registry too large")
            try:d=json.load(f,object_pairs_hook=no_duplicates)
            except Exception as e:raise RegistryError("Invalid registry JSON") from e
        if not isinstance(d,dict) or set(d)!={"version","connections"} or d["version"]!=1 or not isinstance(d["connections"],list) or len(d["connections"])>MAX_CONNECTIONS:
            raise RegistryError("Invalid registry")
        names=set()
        for e in d["connections"]:
            validate_entry(e)
            if e["id"] in names:raise RegistryError("Duplicate connection ID")
            names.add(e["id"])
        return d["connections"]
    def _save(self,entries):
        for e in entries:validate_entry(e)
        payload=json.dumps({"version":1,"connections":entries},indent=2)+"\n"
        if len(payload.encode())>MAX_FILE:raise RegistryError("Registry too large")
        fd,tmp=tempfile.mkstemp(prefix=".registry-",dir=self.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as f:
                os.fchmod(f.fileno(),0o600);f.write(payload);f.flush();os.fsync(f.fileno())
            os.replace(tmp,self.path)
            dirfd=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(dirfd)
            finally:os.close(dirfd)
        finally:
            if os.path.exists(tmp):os.unlink(tmp)
    @contextmanager
    def transaction(self,write=False):
        fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            self.check_file(os.fstat(fd))
            fcntl.flock(fd,fcntl.LOCK_EX)
            entries=self._load()
            yield entries
            if write:self._save(entries)
        finally:os.close(fd)
    def add(self,entry):
        validate_entry(entry)
        with self.transaction(True) as entries:
            if len(entries)>=MAX_CONNECTIONS or any(x["id"]==entry["id"] for x in entries):
                raise RegistryError("Connection exists or registry full")
            entries.append(entry)
    def remove(self,name):
        checked_name(name)
        with self.transaction(True) as entries:
            if not any(e["id"]==name for e in entries):raise RegistryError("No such connection")
            entries[:]=[e for e in entries if e["id"]!=name]
    def pin(self,connection,name,sha,replace=False):
        if not NAME.fullmatch(name) or not PIN.fullmatch(sha):raise RegistryError("Invalid tool name or fingerprint")
        with self.transaction(True) as entries:
            e=next((x for x in entries if x["id"]==connection),None)
            if e is None:raise RegistryError("No such connection")
            t=next((x for x in e["tools"] if x["name"]==name),None)
            if t and t["sha256"]!=sha and not replace:
                raise RegistryError("Contract changed; review it and explicitly replace pin")
            if t:t["sha256"]=sha
            else:e["tools"].append({"name":name,"sha256":sha})
            validate_entry(e)
    def list(self):
        with self.transaction() as entries:return entries

def direct_plan(entries):
    # Portable direct connection descriptors: no tokens, automatic host registration,
    # tool overrides, approval mode or opaque dispatch. Host handles auth/consent.
    return {"version":1,"kind":"manual-direct-connection-plan","note":
            "For each endpoint, use the host's supported custom MCP setup, review its exact exposed tools and authenticate directly. This file does not install or authorize connections.",
            "connections":[{"id":e["id"],"url":e["url"],"scope":e["scope"],"authHint":e["auth"]} for e in entries]}

def portable_mcp(entries):
    return {"$schema":SCHEMA,"mcpServers":{e["id"]:{"type":"streamable-http","url":e["url"]} for e in entries}}

def gateway_config(entries,inspect_only=False):
    nodes=[]
    envs=set()
    for e in entries:
        validate_entry(e)
        if not inspect_only and not e["tools"]:
            raise RegistryError("No reviewed tools; inspect the explicitly chosen server and pin its contracts first")
        if e["auth"]!="none" and not e.get("token_env"):
            raise RegistryError("Protected Gateway route needs a separately provisioned dedicated downstream token; direct plan can use host OAuth")
        n={"id":e["id"],"transport":"streamable-http","url":e["url"],"tools":[] if inspect_only else e["tools"]}
        if e.get("token_env"):
            if e["token_env"] in envs:raise RegistryError("Do not reuse downstream credential variables")
            envs.add(e["token_env"]);n["token_env"]=e["token_env"]
        if e.get("ca_file"):n["ca_file"]=e["ca_file"]
        nodes.append(n)
    if not nodes:raise RegistryError("Add at least one connection")
    return {"version":1,"profile":"private-local","connectors":nodes}

def main():
    p=argparse.ArgumentParser(description="Plan local direct MCP connections; no network or automatic authorization.")
    p.add_argument("--registry",type=Path,default=Path.home()/".config/mcp-gateway/registry.json")
    sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("add");a.add_argument("id");a.add_argument("url")
    a.add_argument("--scope",choices=("remote","private-network"),required=True)
    a.add_argument("--auth",choices=("none","oauth","api-key"),required=True)
    a.add_argument("--token-env");a.add_argument("--ca-file")
    a=sub.add_parser("remove");a.add_argument("id")
    a=sub.add_parser("pin");a.add_argument("id");a.add_argument("tool");a.add_argument("sha256");a.add_argument("--replace",action="store_true")
    sub.add_parser("list")
    a=sub.add_parser("export");a.add_argument("format",choices=("direct-plan","portable-mcp","gateway","inspect-config"))
    ns=p.parse_args()
    try:
        r=Registry(ns.registry)
        if ns.action=="add":
            e={"id":ns.id,"url":ns.url,"scope":ns.scope,"auth":ns.auth,"tools":[]}
            if ns.token_env:e["token_env"]=ns.token_env
            if ns.ca_file:e["ca_file"]=ns.ca_file
            r.add(e);return
        if ns.action=="remove":r.remove(ns.id);return
        if ns.action=="pin":r.pin(ns.id,ns.tool,ns.sha256,ns.replace);return
        entries=r.list()
        if ns.action=="list":out=entries
        elif ns.format=="direct-plan":out=direct_plan(entries)
        elif ns.format=="portable-mcp":out=portable_mcp(entries)
        else:out=gateway_config(entries,inspect_only=(ns.format=="inspect-config"))
        print(json.dumps(out,indent=2))
    except (RegistryError,OSError,ValueError) as exc:
        # Do not include filesystem errors or argument contents that could contain secrets.
        print(str(exc) if isinstance(exc,RegistryError) else "Local registry operation refused.",file=sys.stderr)
        raise SystemExit(1)
if __name__=="__main__":main()
