# cli-dotenv-encrypt

AES-GCM `.env` encryptor letting you commit `.env.enc` files safely into Git with key-file decryption.

Built in Python for developer CLI workflows and media automation—fast, scriptable, and offline-testable.

## Problem

Plaintext `.env` files leak credentials, while binary secret managers complicate local workflows. Value-level AES-256-GCM keeps structure and comments while making committed values opaque.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Generate a key outside Git:

```bash
cli-dotenv-encrypt keygen --output ~/secrets/env.key
```

3. Encrypt and decrypt:

```bash
cli-dotenv-encrypt encrypt --key-file ~/secrets/env.key --input .env --output .env.enc
cli-dotenv-encrypt decrypt --key-file ~/secrets/env.key --input .env.enc --output .env
```

## Architecture

Each non-empty, non-comment value is encrypted independently with a fresh 12-byte nonce. Ciphertext is stored as `ENC1:<base64url(nonce||ciphertext)>`. Decryption authenticates tags, so tampering or the wrong key fails closed.

## Usage

```python
from cli_dotenv_encrypt import decrypt_env, encrypt_env, generate_key

key = generate_key()
encrypted = encrypt_env("TOKEN=abc\n", key)
print(decrypt_env(encrypted, key))
```

CLI commands: `keygen --output PATH`, `encrypt --key-file PATH [--input PATH] [--output PATH]`, and `decrypt --key-file PATH [--input PATH] [--output PATH]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
