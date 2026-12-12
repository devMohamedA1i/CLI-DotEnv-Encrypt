"""CLI for cli-dotenv-encrypt."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import decode_key, decrypt_env, encode_key, encrypt_env, generate_key


def build_parser():
    p = argparse.ArgumentParser(
        prog="cli-dotenv-encrypt",
        description="Encrypt .env values with AES-256-GCM for safe committing.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    kg = sub.add_parser("keygen", help="generate a key file")
    kg.add_argument("--output", "-o", type=Path, required=True)
    enc = sub.add_parser("encrypt", help="encrypt an env file")
    enc.add_argument("--key-file", type=Path, required=True)
    enc.add_argument("--input", "-i", type=Path, default=Path(".env"))
    enc.add_argument("--output", "-o", type=Path, default=Path(".env.enc"))
    dec = sub.add_parser("decrypt", help="decrypt an encrypted env file")
    dec.add_argument("--key-file", type=Path, required=True)
    dec.add_argument("--input", "-i", type=Path, default=Path(".env.enc"))
    dec.add_argument("--output", "-o", type=Path, default=Path(".env"))
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _read_key(path):
    return decode_key(Path(path).read_text(encoding="utf-8"))


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            args.output.write_text(encode_key(generate_key()) + "\n", encoding="utf-8")
            print(f"wrote key to {args.output}")
            return 0
        key = _read_key(args.key_file)
        source = args.input.read_text(encoding="utf-8")
        output = encrypt_env(source, key) if args.command == "encrypt" else decrypt_env(source, key)
        args.output.write_text(output, encoding="utf-8")
        print(f"wrote {args.output}")
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
