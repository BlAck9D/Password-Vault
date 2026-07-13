# Password Vault

This repository keeps two versions of the project side by side.

## Versions

- `old-cli-version/` - the original Python command-line password vault from the old GitHub repo.
- `harbor-web-vault/` - the fresh browser-based encrypted archive site with file attachment support.

## Run The Fresh Web Version

```powershell
cd harbor-web-vault
python server.py
```

Then open:

```text
http://127.0.0.1:8080
```

## Security Note

The web vault is local-first. The archive passphrase is never stored. If the passphrase is forgotten, the encrypted archive cannot be recovered; start a new archive from the unlock screen.
