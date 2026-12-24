#!/usr/bin/env python3
"""Provision PBKDF2-SHA256 user credentials for self-hosted OAuth 2.1 / reviewer accounts.

Writes a mode-0600 JSON file mapping username -> pbkdf2_sha256 hash. Never commit the
generated users.json file to git.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
from pathlib import Path

from oauth_pkce import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Add or update a user in the Meta-MCP Gateway OAuth users file.")
    parser.add_argument("--users-file", type=Path, required=True, help="Path to users.json (kept outside git)")
    parser.add_argument("--username", required=True, help="Username / tenant subject (e.g. openai-reviewer)")
    parser.add_argument("--password", default="", help="Password (leave empty to generate a strong random password)")
    args = parser.parse_args()

    password = args.password or secrets.token_urlsafe(20)
    users: dict[str, str] = {}
    if args.users_file.exists():
        users = json.loads(args.users_file.read_text(encoding="utf-8"))
    users[args.username] = hash_password(password)

    args.users_file.parent.mkdir(parents=True, exist_ok=True)
    args.users_file.write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")
    os.chmod(args.users_file, 0o600)
    print(f"Provisioned user '{args.username}' in {args.users_file} (mode 0600).")
    if not args.password:
        print(f"Generated password (store securely, never commit): {password}")


if __name__ == "__main__":
    main()
