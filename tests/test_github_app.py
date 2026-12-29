"""Tests for agents_keys.github_app — no network, signer is a stub."""
import base64
import io
import json
import urllib.error
import urllib.request

import pytest

from agents_keys.github_app import (
    build_app_jwt,
    format_commit_identity,
    mint_installation_token,
)


def fake_signer(data: bytes) -> bytes:
    return b"sig:" + data[:8]


def decode_segment(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


class TestBuildAppJwt:
    def test_structure_and_claims(self):
        token = build_app_jwt("12345", sign_rs256_fn=fake_signer, now=1000)
        parts = token.split(".")
        assert len(parts) == 3
        assert decode_segment(parts[0]) == {"alg": "RS256", "typ": "JWT"}
        payload = decode_segment(parts[1])
        assert payload["iss"] == "12345"
        assert payload["iat"] == 940  # now - 60
        assert payload["exp"] == 1540  # now + 540
        # signature segment is base64url of signer output over the signing input
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        assert base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)) == b"sig:" + signing_input[:8]

    def test_ttl_capped_at_600(self):
        token = build_app_jwt("app", sign_rs256_fn=fake_signer, now=1000, ttl_s=3600)
        payload = decode_segment(token.split(".")[1])
        assert payload["exp"] == 1600  # now + 600

    def test_short_ttl_respected(self):
        token = build_app_jwt("app", sign_rs256_fn=fake_signer, now=1000, ttl_s=300)
        payload = decode_segment(token.split(".")[1])
        assert payload["exp"] == 1300

    def test_now_defaults_to_time(self):
        token = build_app_jwt("app", sign_rs256_fn=fake_signer)
        payload = decode_segment(token.split(".")[1])
        assert payload["exp"] - payload["iat"] == 600

    def test_non_callable_signer_rejected(self):
        with pytest.raises(TypeError):
            build_app_jwt("app", sign_rs256_fn=None, now=1000)

    def test_empty_signature_rejected(self):
        with pytest.raises(ValueError):
            build_app_jwt("app", sign_rs256_fn=lambda b: b"", now=1000)


class FakeResponse:
    def __init__(self, payload: dict):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, payload=None, error=None):
        self.payload = payload
        self.error = error
        self.requests = []

    def open(self, request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return FakeResponse(self.payload)


def make_http_error(code=403, body=b'{"message":"Forbidden"}'):
    return urllib.error.HTTPError(
        "https://api.github.com/x", code, "err", {}, io.BytesIO(body)
    )


class TestMintInstallationToken:
    def test_post_headers_and_response(self):
        payload = {
            "token": "ghs_abc",
            "expires_at": "2026-01-01T00:00:00Z",
            "permissions": {"contents": "write"},
        }
        opener = FakeOpener(payload=payload)
        result = mint_installation_token(
            "12345", "678", sign_rs256_fn=fake_signer, opener=opener
        )
        assert result == payload
        assert len(opener.requests) == 1
        request = opener.requests[0]
        assert isinstance(request, urllib.request.Request)
        assert request.full_url == "https://api.github.com/app/installations/678/access_tokens"
        assert request.get_method() == "POST"
        auth = request.headers.get("Authorization") or request.headers.get("authorization")
        assert auth.startswith("Bearer ")
        jwt = auth[len("Bearer "):]
        assert len(jwt.split(".")) == 3
        accept = request.headers.get("Accept") or request.headers.get("accept")
        assert accept == "application/vnd.github+json"

    def test_custom_api_base(self):
        opener = FakeOpener(payload={"token": "t", "expires_at": "e", "permissions": {}})
        mint_installation_token(
            "1", "2",
            sign_rs256_fn=fake_signer,
            api_base="https://ghe.example.com/api/v3/",
            opener=opener,
        )
        assert opener.requests[0].full_url == (
            "https://ghe.example.com/api/v3/app/installations/2/access_tokens"
        )

    def test_http_error_fails_loud(self):
        opener = FakeOpener(error=make_http_error())
        with pytest.raises(RuntimeError, match="HTTP 403"):
            mint_installation_token("1", "2", sign_rs256_fn=fake_signer, opener=opener)

    def test_missing_permissions_defaults_empty(self):
        opener = FakeOpener(payload={"token": "t", "expires_at": "e"})
        result = mint_installation_token("1", "2", sign_rs256_fn=fake_signer, opener=opener)
        assert result["permissions"] == {}


class TestFormatCommitIdentity:
    def test_default_no_trailer(self):
        identity = format_commit_identity("klanker", "12345")
        assert identity["name"] == "klanker[bot]"
        assert identity["email"] == "12345+klanker[bot]@users.noreply.github.com"
        assert "trailer" not in identity

    def test_with_trailer(self):
        identity = format_commit_identity("klanker", "12345", include_trailer=True)
        assert identity["trailer"] == (
            "Co-Authored-By: klanker[bot] <12345+klanker[bot]@users.noreply.github.com>"
        )
