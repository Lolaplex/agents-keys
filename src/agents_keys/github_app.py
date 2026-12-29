"""GitHub App JWT + installation token helpers (stdlib-only, injectable RS256 signer)."""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request
from typing import Callable

SignRs256Fn = Callable[[bytes], bytes]

_MAX_TTL_S = 600
_IAT_LEEWAY_S = 60


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _json_b64url(obj: dict) -> str:
    return _b64url(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def build_app_jwt(
    app_id: str,
    *,
    sign_rs256_fn: SignRs256Fn,
    now: int | None = None,
    ttl_s: int = 540,
) -> str:
    """Standard GitHub App JWT: iat = now - 60, exp = now + min(ttl_s, 600).

    `sign_rs256_fn` receives the signing input bytes (header.payload) and
    returns the raw RS256 signature bytes — wire it to openssl CLI or
    `cryptography` as available; no hard dep is added here.
    """
    if not callable(sign_rs256_fn):
        raise TypeError("sign_rs256_fn must be callable")
    if now is None:
        now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {
        "iat": now - _IAT_LEEWAY_S,
        "exp": now + min(ttl_s, _MAX_TTL_S),
        "iss": app_id,
    }
    signing_input = f"{_json_b64url(header)}.{_json_b64url(payload)}".encode("ascii")
    signature = sign_rs256_fn(signing_input)
    if not isinstance(signature, (bytes, bytearray)) or not signature:
        raise ValueError("sign_rs256_fn must return non-empty signature bytes")
    return signing_input.decode("ascii") + "." + _b64url(bytes(signature))


def mint_installation_token(
    app_id: str,
    installation_id: str,
    *,
    sign_rs256_fn: SignRs256Fn,
    api_base: str = "https://api.github.com",
    opener=None,
) -> dict:
    """POST /app/installations/<id>/access_tokens, return token payload.

    Raises RuntimeError on any HTTP error — loud, never degraded.
    """
    jwt = build_app_jwt(app_id, sign_rs256_fn=sign_rs256_fn)
    url = f"{api_base.rstrip('/')}/app/installations/{installation_id}/access_tokens"
    request = urllib.request.Request(
        url,
        data=b"",
        method="POST",
        headers={
            "Authorization": f"Bearer {jwt}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "agents-keys",
        },
    )
    open_url = opener.open if opener is not None else urllib.request.urlopen
    try:
        response = open_url(request)
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"installation token request failed: HTTP {err.code}: {body}"
        ) from err
    with response:
        payload = json.loads(response.read().decode("utf-8"))
    return {
        "token": payload["token"],
        "expires_at": payload["expires_at"],
        "permissions": payload.get("permissions", {}),
    }


def format_commit_identity(
    app_slug: str,
    app_id: str,
    *,
    include_trailer: bool = False,
) -> dict:
    """Git author identity for the app bot; trailer opt-in (suppressible)."""
    name = f"{app_slug}[bot]"
    identity = {
        "name": name,
        "email": f"{app_id}+{name}@users.noreply.github.com",
    }
    if include_trailer:
        identity["trailer"] = f"Co-Authored-By: {name} <{identity['email']}>"
    return identity
