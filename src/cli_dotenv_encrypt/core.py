"""AES-GCM encryption for .env files."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "ENC1:"


class DecryptionError(ValueError):
    pass


def generate_key():
    return AESGCM.generate_key(bit_length=256)


def encode_key(key):
    return base64.urlsafe_b64encode(key).decode()


def decode_key(text):
    raw = str(text).strip()
    try:
        key = base64.urlsafe_b64decode(raw.encode())
    except Exception:
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            key = raw.encode()
    if len(key) != 32:
        raise ValueError("key must decode to 32 bytes for AES-256-GCM")
    return key


def load_key(path):
    return decode_key(Path(path).read_text(encoding="utf-8"))


def encrypt_text(plaintext, key, nonce=None):
    nonce = nonce or os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode(), None)
    return PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode()


def decrypt_text(encoded, key):
    text = str(encoded).strip()
    if not text.startswith(PREFIX):
        raise DecryptionError("encrypted value is missing ENC1 prefix")
    try:
        payload = base64.urlsafe_b64decode(text[len(PREFIX) :].encode())
    except Exception as exc:
        raise DecryptionError("invalid encrypted payload encoding") from exc
    nonce, ciphertext = payload[:12], payload[12:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode()
    except InvalidTag as exc:
        raise DecryptionError("decryption failed: wrong key or tampered ciphertext") from exc


def encrypt_env(plaintext, key):
    out_lines = []
    for line in plaintext.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            out_lines.append(line)
            continue
        name, value = line.split("=", 1)
        out_lines.append(f"{name}={encrypt_text(value, key)}")
    return "\n".join(out_lines) + ("\n" if plaintext.endswith("\n") else "")


def decrypt_env(encrypted, key):
    out_lines = []
    for line in encrypted.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            out_lines.append(line)
            continue
        name, value = line.split("=", 1)
        if value.strip().startswith(PREFIX):
            value = decrypt_text(value.strip(), key)
        out_lines.append(f"{name}={value}")
    return "\n".join(out_lines) + ("\n" if encrypted.endswith("\n") else "")
