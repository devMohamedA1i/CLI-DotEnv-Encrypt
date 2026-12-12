"""AES-GCM .env encryption."""

from .core import (
    DecryptionError,
    decode_key,
    decrypt_env,
    decrypt_text,
    encode_key,
    encrypt_env,
    encrypt_text,
    generate_key,
    load_key,
)

__version__ = "0.1.0"
__all__ = [
    "DecryptionError",
    "decode_key",
    "decrypt_env",
    "decrypt_text",
    "encode_key",
    "encrypt_env",
    "encrypt_text",
    "generate_key",
    "load_key",
]
