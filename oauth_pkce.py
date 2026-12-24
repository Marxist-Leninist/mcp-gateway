"""OAuth 2.1 + PKCE (S256) and RFC 9728 Protected Resource Metadata for Meta-MCP Gateway.

Supports two OAuth modes without committing any credentials or secrets to git:
- builtin: Self-hosted OAuth 2.1 authorization server (PKCE S256 required, RFC 7591
  dynamic client registration, PBKDF2-SHA256 user store from env/file, HS256 JWT
  access tokens bound to issuer + resource audience, rotating refresh tokens).
- external: Validates Bearer JWTs issued by an external OAuth 2.1 / OIDC server via
  JWKS (RS256/ES256) or OAuth 2.0 Token Introspection, strictly enforcing issuer
  and resource/audience binding and mapping the verified `sub` claim to `tenant_id`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from jwt import PyJWKClient


def hash_password(password: str, *, salt_hex: str | None = None, iterations: int = 200_000) -> str:
    """Return a PBKDF2-SHA256 password hash string: pbkdf2_sha256$<iters>$<salt>$<digest>."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time verification of a PBKDF2-SHA256 password hash."""
    try:
        scheme, iters_s, salt_hex, digest_hex = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iters_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def _token_digest(secret_value: str) -> str:
    """Return hex SHA-256 digest so high-entropy OAuth secrets are never stored in plaintext."""
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()


def compute_pkce_s256(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from code_verifier."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _is_allowed_redirect_uri(uri: str) -> bool:
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and parsed.hostname:
        return True
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    return False


@dataclass
class VerifiedPrincipal:
    subject: str
    scope: str = "mcp:tools"
    client_id: str | None = None


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status_code: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


class BuiltinOAuth21Server:
    """Self-hosted OAuth 2.1 + PKCE (S256) server for Meta-MCP Gateway."""

    def __init__(
        self,
        *,
        public_base_url: str,
        signing_secret: str | None = None,
        users: dict[str, str] | None = None,
        users_file: Path | None = None,
        state_file: Path | None = None,
        max_clients: int = 500,
        access_token_ttl: int = 3600,
        refresh_token_ttl: int = 86400 * 30,
        code_ttl: int = 300,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.resource_url = f"{self.public_base_url}/mcp"
        self.issuer = self.public_base_url
        self._signing_secret = (
            signing_secret
            or os.environ.get("MCP_GATEWAY_OAUTH_SIGNING_SECRET")
            or secrets.token_urlsafe(48)
        )
        self.access_token_ttl = access_token_ttl
        self.refresh_token_ttl = refresh_token_ttl
        self.code_ttl = code_ttl

        self._users: dict[str, str] = {}
        if users:
            self._users.update(users)
        if users_file and users_file.exists():
            data = json.loads(users_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(k, str) and isinstance(v, str):
                        self._users[k] = v
        env_users_json = os.environ.get("MCP_GATEWAY_USERS_JSON", "").strip()
        if env_users_json:
            parsed = json.loads(env_users_json)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if isinstance(k, str) and isinstance(v, str):
                        self._users[k] = v

        self._state_file: Path | None = Path(state_file) if state_file is not None else None
        self._max_clients = max(1, int(max_clients))
        self._state_lock = threading.Lock()
        self._clients: dict[str, dict[str, Any]] = {}
        self._csrf_tokens: dict[str, float] = {}
        self._auth_codes: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        self._load_state()

    def _load_state(self) -> None:
        if not self._state_file or not self._state_file.exists():
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        now = time.time()
        clients = raw.get("clients", {})
        if isinstance(clients, dict):
            for cid, rec in clients.items():
                if isinstance(cid, str) and isinstance(rec, dict) and isinstance(rec.get("redirect_uris"), list):
                    self._clients[cid] = dict(rec)
        rts = raw.get("refresh_tokens", {})
        if isinstance(rts, dict):
            for digest, rec in rts.items():
                if isinstance(digest, str) and isinstance(rec, dict) and float(rec.get("expires_at", 0)) > now:
                    self._refresh_tokens[digest] = dict(rec)

    def _save_state_locked(self) -> None:
        if not self._state_file:
            return
        now = time.time()
        self._refresh_tokens = {
            k: v for k, v in self._refresh_tokens.items() if float(v.get("expires_at", 0)) > now
        }
        if len(self._clients) > self._max_clients:
            ordered = sorted(
                self._clients.items(),
                key=lambda kv: int(kv[1].get("client_id_issued_at", 0)),
            )
            for cid, _ in ordered[: len(self._clients) - self._max_clients]:
                self._clients.pop(cid, None)

        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "version": 1,
                "clients": self._clients,
                "refresh_tokens": self._refresh_tokens,
            },
            indent=2,
            sort_keys=True,
        ) + "\n"
        tmp = self._state_file.parent / f".{self._state_file.name}.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._state_file)
            os.chmod(self._state_file, 0o600)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource_url,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools"],
            "resource_documentation": f"{self.public_base_url}/support",
        }

    def authorization_server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.public_base_url}/oauth/authorize",
            "token_endpoint": f"{self.public_base_url}/oauth/token",
            "registration_endpoint": f"{self.public_base_url}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
            "scopes_supported": ["mcp:tools"],
        }

    def register_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        redirect_uris = payload.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            raise OAuthError("invalid_redirect_uri", "redirect_uris must be a non-empty list")
        for uri in redirect_uris:
            if not isinstance(uri, str) or not _is_allowed_redirect_uri(uri):
                raise OAuthError(
                    "invalid_redirect_uri",
                    f"Redirect URI must use https:// (or loopback http://): {uri}",
                )
        client_name = str(payload.get("client_name") or "MCP Client")[:128]
        auth_method = str(payload.get("token_endpoint_auth_method") or "none")
        if auth_method not in {"none", "client_secret_post"}:
            raise OAuthError("invalid_client_metadata", "Unsupported token_endpoint_auth_method")

        client_id = f"mcp_{secrets.token_urlsafe(18)}"
        client_secret = secrets.token_urlsafe(32) if auth_method == "client_secret_post" else None
        record = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "token_endpoint_auth_method": auth_method,
            "client_id_issued_at": int(time.time()),
        }
        response_record = dict(record)
        if client_secret:
            record["client_secret_sha256"] = _token_digest(client_secret)
            record["client_secret_expires_at"] = 0
            response_record["client_secret"] = client_secret
            response_record["client_secret_expires_at"] = 0
        with self._state_lock:
            self._clients[client_id] = record
            self._save_state_locked()
        return response_record

    def validate_authorize_params(self, params: dict[str, str]) -> dict[str, str]:
        if params.get("response_type") != "code":
            raise OAuthError("unsupported_response_type", "Only response_type=code is supported")
        client_id = params.get("client_id", "")
        client = self._clients.get(client_id)
        if not client:
            raise OAuthError("invalid_client", "Unknown client_id")
        redirect_uri = params.get("redirect_uri", "")
        if redirect_uri not in client["redirect_uris"]:
            raise OAuthError("invalid_redirect_uri", "redirect_uri is not registered for this client")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        if not code_challenge or len(code_challenge) < 32:
            raise OAuthError("invalid_request", "PKCE code_challenge is required")
        if code_challenge_method != "S256":
            raise OAuthError("invalid_request", "Only PKCE code_challenge_method=S256 is supported")
        scope = params.get("scope") or "mcp:tools"
        state = params.get("state") or ""
        resource = params.get("resource") or self.resource_url
        if resource.rstrip("/") != self.resource_url.rstrip("/"):
            raise OAuthError("invalid_target", "Requested resource does not match this MCP endpoint")
        return {
            "client_id": client_id,
            "client_name": client["client_name"],
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "scope": scope,
            "state": state,
            "resource": self.resource_url,
        }

    def issue_csrf_token(self) -> str:
        now = time.time()
        # Prune expired tokens
        self._csrf_tokens = {k: exp for k, exp in self._csrf_tokens.items() if exp > now}
        tok = secrets.token_urlsafe(24)
        self._csrf_tokens[tok] = now + 600
        return tok

    def render_authorize_html(self, validated: dict[str, str], *, error_msg: str = "") -> str:
        csrf = self.issue_csrf_token()
        err_block = (
            f'<p style="color:#b91c1c;font-weight:600;">{html.escape(error_msg)}</p>'
            if error_msg
            else ""
        )
        hidden = "\n".join(
            f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
            for k, v in [
                ("response_type", "code"),
                ("client_id", validated["client_id"]),
                ("redirect_uri", validated["redirect_uri"]),
                ("code_challenge", validated["code_challenge"]),
                ("code_challenge_method", "S256"),
                ("scope", validated["scope"]),
                ("state", validated["state"]),
                ("resource", validated["resource"]),
                ("csrf_token", csrf),
            ]
        )
        return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize Meta-MCP Gateway</title></head>
<body style="font-family:system-ui,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;">
  <h1>Authorize {html.escape(validated['client_name'])}</h1>
  <p>Sign in to grant access to your isolated Meta-MCP Gateway workspace (scope: <code>{html.escape(validated['scope'])}</code>).</p>
  {err_block}
  <form method="post" action="/oauth/authorize">
    {hidden}
    <label>Username<br><input name="username" required autocomplete="username" style="width:100%;padding:8px;margin:6px 0 12px;"></label>
    <label>Password<br><input name="password" type="password" required autocomplete="current-password" style="width:100%;padding:8px;margin:6px 0 16px;"></label>
    <button type="submit" style="padding:10px 16px;font-weight:600;">Approve &amp; Continue</button>
  </form>
</body>
</html>"""

    def complete_authorization(self, form: dict[str, str]) -> str:
        validated = self.validate_authorize_params(form)
        csrf = form.get("csrf_token", "")
        exp = self._csrf_tokens.pop(csrf, None)
        if not exp or exp < time.time():
            raise OAuthError("invalid_request", "Invalid or expired CSRF token", status_code=400)

        username = form.get("username", "").strip()
        password = form.get("password", "")
        stored_hash = self._users.get(username)
        if not stored_hash or not verify_password(password, stored_hash):
            raise OAuthError("access_denied", "Invalid username or password", status_code=401)

        code = secrets.token_urlsafe(32)
        self._auth_codes[code] = {
            "subject": username,
            "client_id": validated["client_id"],
            "redirect_uri": validated["redirect_uri"],
            "code_challenge": validated["code_challenge"],
            "scope": validated["scope"],
            "resource": validated["resource"],
            "expires_at": time.time() + self.code_ttl,
        }
        q = {"code": code}
        if validated["state"]:
            q["state"] = validated["state"]
        sep = "&" if "?" in validated["redirect_uri"] else "?"
        return f"{validated['redirect_uri']}{sep}{urlencode(q)}"

    def _issue_tokens(self, *, subject: str, client_id: str, scope: str, resource: str) -> dict[str, Any]:
        now = int(time.time())
        access_payload = {
            "iss": self.issuer,
            "sub": subject,
            "aud": resource,
            "client_id": client_id,
            "scope": scope,
            "iat": now,
            "exp": now + self.access_token_ttl,
            "jti": secrets.token_urlsafe(16),
        }
        access_token = jwt.encode(access_payload, self._signing_secret, algorithm="HS256")
        refresh_token = secrets.token_urlsafe(40)
        rt_digest = _token_digest(refresh_token)
        with self._state_lock:
            self._refresh_tokens[rt_digest] = {
                "subject": subject,
                "client_id": client_id,
                "scope": scope,
                "resource": resource,
                "expires_at": now + self.refresh_token_ttl,
            }
            self._save_state_locked()
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": self.access_token_ttl,
            "refresh_token": refresh_token,
            "scope": scope,
        }

    def exchange_token(self, form: dict[str, str]) -> dict[str, Any]:
        grant_type = form.get("grant_type", "")
        client_id = form.get("client_id", "")
        client = self._clients.get(client_id)
        if not client:
            raise OAuthError("invalid_client", "Unknown client_id", status_code=401)
        if client["token_endpoint_auth_method"] == "client_secret_post":
            provided_secret = form.get("client_secret", "")
            expected_sha = client.get("client_secret_sha256")
            if expected_sha:
                ok_secret = bool(provided_secret) and hmac.compare_digest(
                    _token_digest(provided_secret), expected_sha
                )
            else:
                ok_secret = bool(provided_secret) and hmac.compare_digest(
                    provided_secret, client.get("client_secret", "")
                )
            if not ok_secret:
                raise OAuthError("invalid_client", "Invalid client_secret", status_code=401)

        if grant_type == "authorization_code":
            code = form.get("code", "")
            rec = self._auth_codes.pop(code, None)
            if not rec or rec["expires_at"] < time.time():
                raise OAuthError("invalid_grant", "Authorization code is invalid or expired")
            if rec["client_id"] != client_id:
                raise OAuthError("invalid_grant", "Authorization code was issued to another client")
            if rec["redirect_uri"] != form.get("redirect_uri", ""):
                raise OAuthError("invalid_grant", "redirect_uri mismatch")
            code_verifier = form.get("code_verifier", "")
            if not code_verifier or not hmac.compare_digest(
                compute_pkce_s256(code_verifier), rec["code_challenge"]
            ):
                raise OAuthError("invalid_grant", "PKCE code_verifier verification failed")
            return self._issue_tokens(
                subject=rec["subject"],
                client_id=client_id,
                scope=rec["scope"],
                resource=rec["resource"],
            )

        if grant_type == "refresh_token":
            rt = form.get("refresh_token", "")
            rt_digest = _token_digest(rt) if rt else ""
            with self._state_lock:
                rec = self._refresh_tokens.pop(rt_digest, None)
                if rec is not None:
                    self._save_state_locked()
            if not rec or rec["expires_at"] < time.time():
                raise OAuthError("invalid_grant", "Refresh token is invalid or expired")
            if rec["client_id"] != client_id:
                raise OAuthError("invalid_grant", "Refresh token was issued to another client")
            return self._issue_tokens(
                subject=rec["subject"],
                client_id=client_id,
                scope=rec["scope"],
                resource=rec["resource"],
            )

        raise OAuthError("unsupported_grant_type", f"Unsupported grant_type: {grant_type}")

    def verify_bearer_token(self, token: str) -> VerifiedPrincipal:
        try:
            claims = jwt.decode(
                token,
                self._signing_secret,
                algorithms=["HS256"],
                audience=self.resource_url,
                issuer=self.issuer,
                options={"require": ["sub", "exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise OAuthError("invalid_token", f"Bearer token rejected: {exc}", status_code=401) from exc
        sub = str(claims["sub"]).strip()
        if not sub:
            raise OAuthError("invalid_token", "Token subject is empty", status_code=401)
        return VerifiedPrincipal(
            subject=sub,
            scope=str(claims.get("scope", "mcp:tools")),
            client_id=claims.get("client_id"),
        )


class ExternalOAuth21Validator:
    """Validates Bearer tokens from an external OAuth 2.1 / OIDC issuer (JWKS or Introspection)."""

    def __init__(
        self,
        *,
        public_base_url: str,
        issuer: str,
        jwks_url: str | None = None,
        static_public_key: str | None = None,
        introspection_url: str | None = None,
        introspection_client_id: str | None = None,
        introspection_client_secret: str | None = None,
        algorithms: list[str] | None = None,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.resource_url = f"{self.public_base_url}/mcp"
        self.issuer = issuer.rstrip("/")
        self.jwks_url = jwks_url
        self.static_public_key = static_public_key
        self.introspection_url = introspection_url
        self.introspection_client_id = introspection_client_id
        self.introspection_client_secret = introspection_client_secret
        self.algorithms = algorithms or ["RS256", "ES256"]
        self._jwk_client = PyJWKClient(jwks_url) if jwks_url else None

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource_url,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools"],
            "resource_documentation": f"{self.public_base_url}/support",
        }

    async def verify_bearer_token(self, token: str) -> VerifiedPrincipal:
        if self.static_public_key or self._jwk_client:
            try:
                key: Any = self.static_public_key
                if self._jwk_client:
                    key = self._jwk_client.get_signing_key_from_jwt(token).key
                claims = jwt.decode(
                    token,
                    key,
                    algorithms=self.algorithms,
                    audience=self.resource_url,
                    issuer=self.issuer,
                    options={"require": ["sub", "exp", "iss", "aud"]},
                )
            except jwt.PyJWTError as exc:
                raise OAuthError("invalid_token", f"JWT verification failed: {exc}", status_code=401) from exc
            sub = str(claims["sub"]).strip()
            if not sub:
                raise OAuthError("invalid_token", "Token subject is empty", status_code=401)
            return VerifiedPrincipal(subject=sub, scope=str(claims.get("scope", "mcp:tools")))

        if self.introspection_url:
            auth = (
                (self.introspection_client_id, self.introspection_client_secret)
                if self.introspection_client_id and self.introspection_client_secret
                else None
            )
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.post(
                    self.introspection_url,
                    data={"token": token},
                    auth=auth,
                )
            if resp.status_code != 200:
                raise OAuthError("invalid_token", "Token introspection failed", status_code=401)
            data = resp.json()
            if not data.get("active"):
                raise OAuthError("invalid_token", "Token is not active", status_code=401)
            aud = data.get("aud")
            aud_ok = (aud == self.resource_url) or (
                isinstance(aud, list) and self.resource_url in aud
            )
            if not aud_ok:
                raise OAuthError("invalid_token", "Token audience does not match resource", status_code=401)
            sub = str(data.get("sub", "")).strip()
            if not sub:
                raise OAuthError("invalid_token", "Introspected token missing subject", status_code=401)
            return VerifiedPrincipal(subject=sub, scope=str(data.get("scope", "mcp:tools")))

        raise OAuthError("server_error", "External OAuth validator has no JWKS or introspection configured", status_code=500)
