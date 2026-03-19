# Smart Password Security Tool (SPS)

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

