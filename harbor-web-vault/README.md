# Harbor Vault + Smart Password Security Tool (SPS)

Harbor Archive is a static, browser-based personal vault for passwords, private notes, and important files. It is designed to be safely hosted online as a static app: encryption and decryption happen in the browser, and the server never receives a master password or decrypted vault data.

## Run the vault

```bash
python server.py
```

Open `http://localhost:8080`. For a public deployment, use HTTPS (for example, behind Caddy, Nginx, Cloudflare Pages, or a container platform). The included `Dockerfile` runs the same static server:

```bash
docker build -t harbor-vault .
docker run --rm -p 8080:8080 harbor-vault
```

### Security model and limits

- A master passphrase derives a key-encryption key using PBKDF2-HMAC-SHA-256 (600,000 iterations and a unique 128-bit salt). That key wraps a separate random 256-bit data-encryption key.
- Vault records and every attached file use their own fresh 96-bit AES-256-GCM nonce, authenticated with item-specific context. Encrypted file ciphertext is stored in browser IndexedDB; file names and metadata remain inside the separately encrypted vault record.
- Any file extension is supported up to 50 MB per file. It is processed and encrypted in the browser, never uploaded. Browser storage quotas still apply, so retain an encrypted archive backup.
- The archive auto-locks after five minutes. A downloaded encrypted archive contains both the encrypted vault envelope and encrypted file ciphertext and can be restored from the sidebar; treat it as sensitive and retain the passphrase separately. Restoring replaces the current local archive.
- This is a personal, local-first vault. It does **not** yet provide account recovery, multi-device sync, sharing, MFA, security review, or independent cryptographic audit. Do not market it as equivalent to 1Password before those controls and an external audit exist.

"More encryption stages" alone do not guarantee better security. The data-key / key-wrapping design separates responsibilities and supports future passphrase changes without re-encrypting every file; it is stronger and easier to audit than stacking arbitrary ciphers. Browser cryptography is not post-quantum; AES-256 provides a conservative symmetric-key margin, but future post-quantum upgrades need a versioned, independently reviewed design.

For an online sync service, keep the current client-side envelope encryption and add an audited zero-knowledge sync protocol, WebAuthn/PAKE authentication, rate limiting, monitoring, encrypted backups, incident response, and third-party penetration testing. Do not upload decrypted records or use a server-held encryption key.

## Existing SPS CLI

This repository contains a Windows-friendly Python CLI.

## Commands

- `sps generate` — generate a strong random password
- `sps pw` — short alias for `sps generate` in password mode
- `sps pp` — short alias for `sps generate --passphrase`
- `sps generate-text` — like `sps generate --format text`
- `sps generate-json` — like `sps generate --format json`
- `sps check "<password>"` — strength report + suggestions (offline)
- `sps breach "<password>"` — breach status using k‑anonymity (network)
- `sps ip` — show public IP + best-effort geo/ASN enrichment (network)
- `sps advise "<password>"` — actionable suggestions (offline)

## Install (dev)

```bash
python -m pip install -e .
```

## Usage

```bash
sps generate
sps generate --length 24 --no-symbols

sps check "correct horse battery staple"
sps advise "correct horse battery staple"

sps breach "correct horse battery staple"
sps ip
sps ip --enrich
```

## Security note

- **No password logging**: the tool does not print your password back to the terminal.
- **No password storage**: the tool does not write passwords to disk.
- **Network calls are explicit**: only `sps breach` and `sps ip` make network requests.
- **Breach check uses k‑anonymity**: only the first 5 hex characters of the password's SHA‑1 are sent to the range API.

