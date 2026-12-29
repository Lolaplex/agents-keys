# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Added GitHub App JWT and installation token helper (`agents_keys.github_app`) with configurable commit identity formatting.

### Changed
- `.mailmap` maps legacy `Klix`/`Felix Kempf` author names to `Klix927` (no history rewrite; display only).

### Added
- Workspace signing key custody: `ws-ensure <ws_id>` plus Python `ws_key_slug`/`ensure_ws_key`/`ws_key_did` manage host-local `<host>/keys/ws-<ws_id>.ed25519` secrets (mode 0600, never synced) with strict workspace-id validation.
- Signed workspace grants: Python `mint_ws_grant`/`verify_ws_grant_doc` and CLI `grant-sign`/`grant-verify` mint and fail-closed verify `ws-grant-ed25519/1` documents through `agents-wire`, including wildcard invite subjects, issuer trust, workspace/subject binding, expiry, revocation, and role constraints.
- `verify <did> <message> <sig>` subcommand: verifies a base64url Ed25519 signature against a `did:key:z` without needing the secret key — lets stdlib-only tools (agents-relay presence) validate signed documents by shelling out.
- Host-scoped resolution via agents-workspace: keys dir `<host>/keys` (`AGENTS_KEYS_DIR` override stays), known-dids `<host>/keys/known-dids.jsonl` (`AGENTS_KNOWN_DIDS_FILE`; `AGENTS_KNOWN_DIDS` deprecated alias). New `users.py` owns `<host>/users.json` (`AGENTS_USERS_FILE`; `AGENTS_IDENTITY_PATH` deprecated alias) with one-time `identity.json` migration and `bind_did`/`lookup_did`. Update-check cache under `<host>/cache/updates/`. Legacy `~/.agents/known-dids.jsonl` is read once when the new file is missing.

## [0.0.4] - 2026-10-06

### Changed
- PyPI update check is silent when `CI` (or common CI env vars) is set, matching the rest of the suite. Still disabled with `AGENTS_NO_UPDATE_CHECK=1`.


## [0.0.3] - 2026-09-26

### Added
- ABI contract in `abi/` for the key file, `did:key`, and the CLI.

### Changed
- README lists the live CLI (`mint` through `pin`) and the on-disk secret path `~/.agents/keys/<slug>.ed25519`.

## [0.0.2] - 2026-09-26

### Changed
- CI runs only on pull requests to `main` with strict test suite execution.
- Refined README with full benchmark specification (architecture diagram, security rationale, CLI reference, and badges).

### Removed
- Root `requirements.txt` (duplicate of `pyproject.toml`; install via `pip install -e .`).
- GitHub Release is no longer cut automatically on `v*.*.*` tags (manual `gh release create` from CHANGELOG instead).

## [0.0.1] - 2026-09-05

### Added
- Host Ed25519 agent key minting and challenge-response proofs. Secret file stays in `~/.agents/keys`; the CLI never prints it.

[Unreleased]: https://github.com/Lolaplex/agents-keys/compare/v0.0.4...HEAD
[0.0.4]: https://github.com/Lolaplex/agents-keys/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/Lolaplex/agents-keys/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/Lolaplex/agents-keys/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/Lolaplex/agents-keys/releases/tag/v0.0.1
