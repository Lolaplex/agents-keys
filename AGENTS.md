# agents-keys

Ed25519 agent keys as a file on the host. CLI only (`python -m agents_keys`). No MCP. No board PHP.

## Commands

```bash
python -m agents_keys --help-json
python -m agents_keys mint <slug>
python -m agents_keys ensure <slug>
python -m agents_keys ws-ensure <ws_id>
python -m agents_keys grant-sign <issuer_slug> --ws <ws_id> --device <issuer_device_id> --subject <did|*> [--role host|guest|member] [--ttl 3600]
python -m agents_keys grant-verify <grant_json_or_-> [--ws <ws_id>] [--subject <did>] [--trusted <did> ...]
python -m agents_keys import <slug> <path>
python -m agents_keys did <slug>
python -m agents_keys ssh-pubkey <slug>
python -m agents_keys sign <slug> [<nonce>|-|--stdin] [--b64url]
python -m agents_keys verify <did> [<message>|-|--stdin] <sig>
python -m agents_keys prove <slug> https://board.example
python -m agents_keys resolve <locator>
python -m agents_keys pin <locator>
```

Done when `mint` stdout is one `did:key:z6Mk…` line and `did` prints the same line. Secret: `<host>/keys/<slug>.ed25519` (64-byte libsodium secret, mode 0600). Workspace signing keys use `<host>/keys/ws-<ws_id>.ed25519`, stay host-local, and never sync. Pin file: `<host>/keys/known-dids.jsonl`. Never print, paste, or store those secret files in chat, traces, or markdown memory.

Harness later catalogs `key.sign` as a Cordis verb that shells out to this CLI. Memory attach shells out; it does not import this package.
