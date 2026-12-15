"""Workspace signing key custody and signed workspace grant tests."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents_wire.errors import GrantError

from agents_keys.grants import mint_ws_grant, verify_ws_grant_doc
from agents_keys.store import ensure_ws_key, load, mint, ws_key_did, ws_key_slug

ROOT = Path(__file__).resolve().parents[1]


def _pythonpath() -> str:
    parts = [str(ROOT / "src")]
    for sibling in ("agents-wire", "agents-workspace"):
        src = ROOT.parent / sibling / "src"
        if src.is_dir():
            parts.append(str(src))
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        parts.extend(part for part in existing.split(os.pathsep) if part)
    return os.pathsep.join(dict.fromkeys(parts))


class TestWorkspaceKeyCustody(unittest.TestCase):
    def test_ws_key_slug_strict_ids(self):
        self.assertEqual(ws_key_slug("ws-alpha_1"), "ws-ws-alpha_1")
        self.assertEqual(ws_key_slug("A9-_"), "ws-A9-_")
        self.assertEqual(ws_key_slug("x" * 64), "ws-" + "x" * 64)

    def test_ws_key_slug_refuses_traversal_and_bad_ids(self):
        bad_ids = [
            "",
            " ",
            "../ws",
            "ws/../x",
            "ws\\x",
            "ws.x",
            "-ws",
            "_ws",
            "x" * 65,
            "a b",
            " a",
            "a ",
            "a/b",
            "a\x00b",
        ]
        for bad in bad_ids:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    ws_key_slug(bad)
        with self.assertRaises(ValueError):
            ws_key_slug(None)  # type: ignore[arg-type]

    def test_ensure_ws_key_host_dir_layout_idempotent_and_mode(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td) / "host"
            self.assertIsNone(ws_key_did("ws-alpha", host_dir=host))
            did1 = ensure_ws_key("ws-alpha", host_dir=host)
            path = host / "keys" / "ws-ws-alpha.ed25519"
            self.assertTrue(path.is_file())
            self.assertEqual(len(path.read_bytes()), 64)
            self.assertTrue(did1.startswith("did:key:z6Mk"))
            self.assertEqual(ws_key_did("ws-alpha", host_dir=host), did1)
            did2 = ensure_ws_key("ws-alpha", host_dir=host)
            self.assertEqual(did2, did1)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_ensure_ws_key_honors_agents_keys_dir(self):
        with tempfile.TemporaryDirectory() as td:
            keys = Path(td) / "keys"
            with patch.dict(os.environ, {"AGENTS_KEYS_DIR": str(keys)}):
                did = ensure_ws_key("ws-env")
                self.assertEqual(ws_key_did("ws-env"), did)
            self.assertTrue((keys / "ws-ws-env.ed25519").is_file())

    def test_ws_key_did_refuses_bad_id_without_creating(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                ws_key_did("../x", host_dir=td)
            self.assertFalse((Path(td) / "keys").exists())


class TestWorkspaceGrantApi(unittest.TestCase):
    def _issuer(self, host: Path, slug: str = "issuer") -> str:
        mint(slug, host_dir=host)
        return load(slug, host_dir=host)[1]

    def test_grant_mint_verify_roundtrip_and_secret_not_exposed(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            issuer_did = self._issuer(host)
            subject_did = self._issuer(host, "subject")
            grant = mint_ws_grant(
                "issuer",
                ws_id="ws-alpha",
                issuer_device_id="device-1",
                subject_did=subject_did,
                role="member",
                ttl_seconds=300,
                min_ord=7,
                host_dir=host,
            )
            self.assertEqual(grant["schema"], "ws-grant-ed25519/1")
            self.assertEqual(grant["issuer_did"], issuer_did)
            self.assertEqual(grant["subject_did"], subject_did)
            self.assertEqual(grant["min_ord"], 7)
            secret = (host / "keys" / "issuer.ed25519").read_bytes()
            self.assertNotIn(secret[:32].hex(), json.dumps(grant))
            verified = verify_ws_grant_doc(
                grant,
                expected_ws_id="ws-alpha",
                expected_subject_did=subject_did,
                trusted_issuers={issuer_did},
                revoked_jtis=set(),
                allowed_roles={"member", "host"},
            )
            self.assertEqual(verified, grant)

    def test_wildcard_invite_grant_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            issuer_did = self._issuer(host)
            subject_did = self._issuer(host, "subject")
            grant = mint_ws_grant(
                "issuer",
                ws_id="ws-alpha",
                issuer_device_id="device-1",
                subject_did="*",
                role="guest",
                host_dir=host,
            )
            verified = verify_ws_grant_doc(
                grant,
                expected_ws_id="ws-alpha",
                expected_subject_did=subject_did,
                trusted_issuers=[issuer_did],
            )
            self.assertEqual(verified["subject_did"], "*")
            self.assertEqual(verified["role"], "guest")

    def test_expired_grant_refused(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            self._issuer(host)
            grant = mint_ws_grant(
                "issuer",
                ws_id="ws-alpha",
                issuer_device_id="device-1",
                subject_did="*",
                ttl_seconds=1,
                host_dir=host,
            )
            with patch("agents_wire.grants.time.time", return_value=grant["exp"] + 61):
                with self.assertRaisesRegex(GrantError, "expired"):
                    verify_ws_grant_doc(grant)

    def test_tampered_payload_or_signature_refused(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            self._issuer(host)
            grant = mint_ws_grant(
                "issuer",
                ws_id="ws-alpha",
                issuer_device_id="device-1",
                subject_did="*",
                host_dir=host,
            )
            with self.assertRaises(GrantError):
                verify_ws_grant_doc(dict(grant, role="host"))
            bad_sig = ("B" if grant["sig"][0] == "A" else "A") + grant["sig"][1:]
            with self.assertRaises(GrantError):
                verify_ws_grant_doc(dict(grant, sig=bad_sig))

    def test_untrusted_wrong_ws_subject_revoked_and_role_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            issuer_did = self._issuer(host)
            subject_did = self._issuer(host, "subject")
            other_did = self._issuer(host, "other")
            grant = mint_ws_grant(
                "issuer",
                ws_id="ws-alpha",
                issuer_device_id="device-1",
                subject_did=subject_did,
                host_dir=host,
            )
            refusal_cases = [
                ("untrusted", {"trusted_issuers": {other_did}}),
                ("wrong ws", {"expected_ws_id": "ws-beta"}),
                ("wrong subject", {"expected_subject_did": other_did}),
                ("revoked", {"revoked_jtis": {grant["jti"]}}),
                ("role", {"allowed_roles": {"host"}}),
            ]
            for name, kwargs in refusal_cases:
                with self.subTest(name=name):
                    with self.assertRaises(GrantError):
                        verify_ws_grant_doc(grant, **kwargs)
            verified = verify_ws_grant_doc(grant, trusted_issuers={issuer_did})
            self.assertEqual(verified["issuer_did"], issuer_did)

    def test_missing_issuer_key_refused(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(FileNotFoundError):
                mint_ws_grant(
                    "missing",
                    ws_id="ws-alpha",
                    issuer_device_id="device-1",
                    subject_did="*",
                    host_dir=td,
                )

    def test_wire_signer_receives_only_32_byte_seed(self):
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            self._issuer(host)
            from agents_keys.grants import wire_grants

            real_sign = wire_grants.sign_ws_grant
            seed_lengths = []

            def spy_sign(seed, **kwargs):
                seed_lengths.append(len(seed))
                return real_sign(seed, **kwargs)

            with patch("agents_keys.grants.wire_grants.sign_ws_grant", side_effect=spy_sign):
                mint_ws_grant(
                    "issuer",
                    ws_id="ws-alpha",
                    issuer_device_id="device-1",
                    subject_did="*",
                    host_dir=host,
                )
            self.assertEqual(seed_lengths, [32])


class TestWorkspaceGrantCli(unittest.TestCase):
    def _run(
        self,
        *args: str,
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        merged = dict(os.environ)
        merged["PYTHONPATH"] = _pythonpath()
        merged["AGENTS_NO_UPDATE_CHECK"] = "1"
        if env:
            merged.update(env)
        return subprocess.run(
            [sys.executable, "-m", "agents_keys", *args],
            cwd=ROOT,
            input=input_text,
            capture_output=True,
            text=True,
            env=merged,
        )

    def test_help_json_includes_ws_key_and_grant_commands(self):
        proc = self._run("--help-json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        for name in ("ws-ensure", "grant-sign", "grant-verify"):
            self.assertIn(name, data["commands"])
            self.assertIn("side_effects", data["commands"][name])
        self.assertEqual(data["commands"]["ws-ensure"]["side_effects"], "mutating")
        self.assertEqual(data["commands"]["grant-sign"]["side_effects"], "read-only")
        self.assertEqual(data["commands"]["grant-verify"]["side_effects"], "read-only")

    def test_ws_ensure_prints_did_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            env = {"AGENTS_KEYS_DIR": str(Path(td) / "keys")}
            first = self._run("ws-ensure", "ws-alpha", env=env)
            second = self._run("ws-ensure", "ws-alpha", env=env)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertTrue(first.stdout.strip().startswith("did:key:z6Mk"))
            self.assertEqual(second.stdout, first.stdout)

    def test_ws_ensure_bad_id_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            env = {"AGENTS_KEYS_DIR": str(Path(td) / "keys")}
            proc = self._run("ws-ensure", "../x", env=env)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("invalid workspace id", proc.stderr)

    def _sign_fixture(self, td: str) -> tuple[dict[str, str], str, str]:
        keys = Path(td) / "keys"
        with patch.dict(os.environ, {"AGENTS_KEYS_DIR": str(keys)}):
            issuer_did = mint("issuer")["did"]
            subject_did = mint("subject")["did"]
        env = {"AGENTS_KEYS_DIR": str(keys)}
        proc = self._run(
            "grant-sign",
            "issuer",
            "--ws",
            "ws-alpha",
            "--device",
            "device-1",
            "--subject",
            subject_did,
            "--role",
            "member",
            "--ttl",
            "300",
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        grant_text = proc.stdout.strip()
        grant = json.loads(grant_text)
        self.assertEqual(grant["issuer_did"], issuer_did)
        self.assertEqual(grant["subject_did"], subject_did)
        return env, grant_text, subject_did

    def test_grant_sign_verify_stdin_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            env, grant_text, subject_did = self._sign_fixture(td)
            issuer_did = json.loads(grant_text)["issuer_did"]
            proc = self._run(
                "grant-verify",
                "-",
                "--ws",
                "ws-alpha",
                "--subject",
                subject_did,
                "--trusted",
                issuer_did,
                input_text=grant_text,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), json.loads(grant_text))

    def test_grant_verify_direct_json_argument(self):
        with tempfile.TemporaryDirectory() as td:
            env, grant_text, _subject_did = self._sign_fixture(td)
            proc = self._run("grant-verify", grant_text, "--ws", "ws-alpha", env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), json.loads(grant_text))

    def test_grant_verify_wrong_ws_untrusted_and_malformed_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            env, grant_text, subject_did = self._sign_fixture(td)
            wrong_ws = self._run(
                "grant-verify",
                "-",
                "--ws",
                "ws-beta",
                input_text=grant_text,
                env=env,
            )
            self.assertEqual(wrong_ws.returncode, 1)
            self.assertIn("workspace id mismatch", wrong_ws.stderr)
            untrusted = self._run(
                "grant-verify",
                "-",
                "--trusted",
                subject_did,
                input_text=grant_text,
                env=env,
            )
            self.assertEqual(untrusted.returncode, 1)
            self.assertIn("issuer is not trusted", untrusted.stderr)
            malformed = self._run("grant-verify", "-", input_text="{not-json", env=env)
            self.assertEqual(malformed.returncode, 1)
            self.assertTrue(malformed.stderr.strip())
            tampered_doc = json.loads(grant_text)
            tampered_doc["role"] = "host"
            tampered = self._run(
                "grant-verify",
                json.dumps(tampered_doc),
                env=env,
            )
            self.assertEqual(tampered.returncode, 1)
            self.assertIn("invalid Ed25519 signature", tampered.stderr)


if __name__ == "__main__":
    unittest.main()
