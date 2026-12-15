"""Host-key custody bridge for signed workspace grants."""
from __future__ import annotations

from agents_wire import grants as wire_grants

from .store import load


def _issuer_seed(issuer_slug: str, host_dir=None) -> bytes:
    key, _did, _path = load(issuer_slug, host_dir=host_dir)
    return key.encode()


def mint_ws_grant(
    issuer_slug: str,
    *,
    ws_id: str,
    issuer_device_id: str,
    subject_did: str,
    role: str = "member",
    ttl_seconds: int = 3600,
    min_ord: int | None = None,
    host_dir=None,
) -> dict:
    """Mint a workspace grant signed by a host-custody key.

    The seed is loaded only inside this process and is never returned, printed,
    or stored in the grant document.
    """
    seed = _issuer_seed(issuer_slug, host_dir)
    return wire_grants.sign_ws_grant(
        seed,
        ws_id=ws_id,
        issuer_device_id=issuer_device_id,
        subject_did=subject_did,
        role=role,
        ttl_seconds=ttl_seconds,
        min_ord=min_ord,
    )


def verify_ws_grant_doc(
    grant: dict,
    *,
    expected_ws_id=None,
    expected_subject_did=None,
    trusted_issuers=None,
    revoked_jtis=None,
    allowed_roles=None,
) -> dict:
    """Verify a workspace grant document fail-closed via agents-wire."""
    return wire_grants.verify_ws_grant(
        grant,
        expected_ws_id=expected_ws_id,
        expected_subject_did=expected_subject_did,
        trusted_issuers=trusted_issuers,
        revoked_jtis=revoked_jtis,
        allowed_roles=allowed_roles,
    )
