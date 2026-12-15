"""Agent Ed25519 files: <host>/keys/<slug>.ed25519 (libsodium secret)."""
from __future__ import annotations

import os
import re
from pathlib import Path

from nacl.signing import SigningKey

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_WS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_WS_SLUG = re.compile(r"^ws-[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_SIG_B64URL = re.compile(r"^[A-Za-z0-9_-]{86}$")


def slug_ok(slug: str) -> bool:
    return bool(_SLUG.match(slug) or _WS_SLUG.fullmatch(slug))


def _host_dir_fallback() -> Path:
    raw = os.environ.get("AGENTS_HOST_DIR", "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".agents"


def keys_dir() -> Path:
    env = os.environ.get("AGENTS_KEYS_DIR", "").strip()
    if env:
        return Path(env)
    try:
        from agents_workspace import Host

        return Host.from_env().keys
    except ImportError:
        return _host_dir_fallback() / "keys"


def _keys_dir_for_host(host_dir=None) -> Path:
    if host_dir is None:
        return keys_dir()
    return Path(host_dir).expanduser() / "keys"


def key_path(slug: str, host_dir=None) -> Path:
    if not slug_ok(slug):
        raise ValueError("slug must be lowercase [a-z0-9._-], start with a letter or digit")
    return _keys_dir_for_host(host_dir) / f"{slug}.ed25519"


def ws_key_slug(ws_id: str) -> str:
    """Workspace key slug for a strict workspace id (alnum start, then alnum/_/-)."""
    if not isinstance(ws_id, str) or not _WS_ID.fullmatch(ws_id):
        raise ValueError(f"invalid workspace id: {ws_id!r}")
    return f"ws-{ws_id}"


def _ws_key_path(ws_id: str, host_dir=None) -> Path:
    return _keys_dir_for_host(host_dir) / f"{ws_key_slug(ws_id)}.ed25519"


def _b58_encode(data: bytes) -> str:
    digits = [0]
    for byte in data:
        carry = byte
        for i, d in enumerate(digits):
            carry += d * 256
            digits[i] = carry % 58
            carry //= 58
        while carry:
            digits.append(carry % 58)
            carry //= 58
    pad = 0
    for byte in data:
        if byte != 0:
            break
        pad += 1
    return ("1" * pad) + "".join(_B58[d] for d in reversed(digits))


def _b58_decode(base58: str) -> bytes:
    if base58 == "":
        return b""
    map_ = {c: i for i, c in enumerate(_B58)}
    digits = [0]
    for char in base58:
        if char not in map_:
            raise ValueError("invalid base58 character")
        carry = map_[char]
        for i, d in enumerate(digits):
            carry += d * 58
            digits[i] = carry % 256
            carry //= 256
        while carry:
            digits.append(carry % 256)
            carry //= 256
    pad = 0
    for char in base58:
        if char != "1":
            break
        pad += 1
    return b"\x00" * pad + bytes(reversed(digits))


def _trim_trailing_crlf(data: bytes) -> bytes:
    while data.endswith((b"\n", b"\r")):
        data = data[:-1]
    return data


def signing_key_from_file(path: Path | str) -> SigningKey:
    raw = Path(path).read_bytes()
    if len(raw) == 64:
        return SigningKey(raw[:32])
    if len(raw) == 32:
        return SigningKey(raw)
    if raw.endswith((b"\n", b"\r")):
        raw = _trim_trailing_crlf(raw)
    if len(raw) == 64:
        return SigningKey(raw[:32])
    if len(raw) == 32:
        return SigningKey(raw)
    try:
        text = raw.decode("ascii").strip().lower()
    except UnicodeDecodeError:
        raise ValueError("key file must be 64-byte secret, 32-byte seed, or hex of either")
    if len(text) == 128 and all(c in "0123456789abcdef" for c in text):
        blob = bytes.fromhex(text)
        return SigningKey(blob[:32])
    if len(text) == 64 and all(c in "0123456789abcdef" for c in text):
        return SigningKey(bytes.fromhex(text))
    raise ValueError("key file must be 64-byte secret, 32-byte seed, or hex of either")


def did_key_from_signing_key(key: SigningKey) -> str:
    prefixed = b"\xed\x01" + bytes(key.verify_key)
    return "did:key:z" + _b58_encode(prefixed)


def verify_key_from_did(did: str) -> "VerifyKey":
    """Public key embedded in a did:key:z multibase string."""
    from nacl.signing import VerifyKey

    if not did.startswith("did:key:z"):
        raise ValueError("id is not a did:key")
    raw = _b58_decode(did[len("did:key:z"):])
    if len(raw) != 34 or raw[0] != 0xED or raw[1] != 0x01:
        raise ValueError("did:key does not carry an ed25519 key")
    return VerifyKey(bytes(raw[2:]))


def verify_did(did: str, message: bytes, signature_b64url: str) -> None:
    """Verify an Ed25519 signature (base64url, no padding) made by `did`.
    Raises on any failure — callers surface the reason, never swallow it."""
    import base64

    if not _SIG_B64URL.match(signature_b64url):
        raise ValueError("sig is not base64url: expected 86 unpadded base64url chars")
    sig = base64.urlsafe_b64decode(signature_b64url + "==")
    if len(sig) != 64:
        raise ValueError("sig malformed: not 64 bytes")
    try:
        verify_key_from_did(did).verify(message, sig)
    except ValueError:
        raise
    except Exception:
        raise ValueError("signature does not verify")


def did_from_path(path: Path | str) -> str:
    return did_key_from_signing_key(signing_key_from_file(path))


def sign_hex(key: SigningKey, message: str) -> str:
    return key.sign(message.encode("utf-8")).signature.hex()


def sign_b64url(key: SigningKey, data: bytes) -> str:
    """Unpadded base64url signature (86 chars) — the format verify_did accepts."""
    import base64

    return base64.urlsafe_b64encode(key.sign(data).signature).decode("ascii").rstrip("=")


def load(slug: str, host_dir=None) -> tuple[SigningKey, str, Path]:
    path = key_path(slug, host_dir=host_dir)
    if not path.is_file():
        raise FileNotFoundError(f"missing {path}")
    key = signing_key_from_file(path)
    return key, did_key_from_signing_key(key), path


def sodium_secret_bytes(key: SigningKey) -> bytes:
    return key.encode() + key.verify_key.encode()


def _mint_key_at_path(path: Path) -> SigningKey:
    directory = path.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = SigningKey.generate()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise FileExistsError(f"key already exists: {path}") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(sodium_secret_bytes(key))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def mint(slug: str, host_dir=None) -> dict[str, str]:
    path = key_path(slug, host_dir=host_dir)
    key = _mint_key_at_path(path)
    return {"slug": slug, "path": str(path), "did": did_key_from_signing_key(key)}


def ensure_ws_key(ws_id: str, *, host_dir=None) -> str:
    """Ensure the host-local workspace signing key exists; return its did:key."""
    path = _ws_key_path(ws_id, host_dir)
    try:
        key = _mint_key_at_path(path)
    except FileExistsError:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        key = signing_key_from_file(path)
    return did_key_from_signing_key(key)


def ws_key_did(ws_id: str, *, host_dir=None) -> str | None:
    """Return the existing workspace key did:key without minting it."""
    path = _ws_key_path(ws_id, host_dir)
    if not path.is_file():
        return None
    return did_from_path(path)
