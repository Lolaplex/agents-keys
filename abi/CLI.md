# CLI

Installed command: `agents-keys`. No MCP. No subcommand prints help.

Stdout is public data only.

- `agents-keys mint <slug>` — create `<slug>.ed25519`. Fails if the file exists. Stdout: one `did:key` line. Stderr: the path.
- `agents-keys import <slug> <path>` — copy an unencrypted OpenSSH or libsodium secret into the host file. Stdout: `did:key`.
- `agents-keys ws-ensure <ws_id>` — ensure the host-local workspace signing key `ws-<ws_id>.ed25519` exists. Stdout: one `did:key` line.
- `agents-keys grant-sign <issuer_slug> --ws <ws_id> --device <issuer_device_id> --subject <did|*> [--role host|guest|member] [--ttl 3600]` — sign one workspace grant with a host-custody key. Stdout: canonical grant JSON.
- `agents-keys grant-verify <grant_json_or_-> [--ws <ws_id>] [--subject <did>] [--trusted <did> ...]` — verify one workspace grant fail-closed. Stdout: canonical verified grant JSON; refusal exits non-zero and writes the reason to stderr.
- `agents-keys did <slug>` — `did:key` from the existing file.
- `agents-keys ssh-pubkey <slug>` — one `ssh-ed25519` public line.
- `agents-keys sign <slug> <nonce>` — hex Ed25519 signature over the nonce UTF-8.
- `agents-keys prove <slug> <board-url> [--verb V] [--handle H] [--successor-did DID]` — HTTPS or HTTP board URL. Fetches a challenge. Stdout is one JSON object: `did`, `nonce`, `signature`. Adds `event_signature` when the challenge includes `event_canonical`.
- `agents-keys resolve <locator>` — fetch `did.json` or a mailto home document. Stdout is keys JSON. Exit 3 on pin mismatch.
- `agents-keys pin <locator>` — resolve and append the TOFU pin.

`python -m agents_keys --help-json` prints the machine catalog.
