"""Fixed synthetic profile: no configurable connectors, secrets, or HTTP listener."""
import argparse
import asyncio
import sys
from pathlib import Path
from gateway import serve

# Reviewed contract from sample_catalog.TOOL. It is versioned, not computed from
# unknown downstream runtime state or caller data.
PIN = "865cff54d08971b55f26719518599ea15cf539f18758218f9cc9400edc20c75a"

def config():
    sample=Path(__file__).with_name("sample_catalog.py").resolve()
    return {"version":1,"profile":"private-local","connectors":[
        {"id":label,"transport":"stdio","command":sys.executable,
         "args":[str(sample),label],"tools":[{"name":"lookup","sha256":PIN}],
         "timeout_seconds":10}
        for label in ("alpha","beta")
    ]}

def main():
    # No config/URL/executable/credential options in the public demo.
    p=argparse.ArgumentParser(description="Run fixed synthetic MCP demo on stdio.")
    p.parse_args()
    asyncio.run(serve(config()))

if __name__=="__main__":
    main()
