import pytest

from cli_dotenv_encrypt import (
    DecryptionError,
    decode_key,
    decrypt_env,
    decrypt_text,
    encode_key,
    encrypt_env,
    encrypt_text,
    generate_key,
)
from cli_dotenv_encrypt.cli import main


@pytest.fixture
def key():
    return generate_key()


def test_value_roundtrip(key):
    encoded = encrypt_text("hello secret", key)
    assert encoded.startswith("ENC1:")
    assert "hello" not in encoded
    assert decrypt_text(encoded, key) == "hello secret"


def test_tamper_and_wrong_key(key):
    encoded = encrypt_text("secret", key)
    tampered = encoded[:-2] + "AA"
    with pytest.raises(DecryptionError):
        decrypt_text(tampered, key)
    with pytest.raises(DecryptionError):
        decrypt_text(encoded, generate_key())


def test_env_roundtrip_preserves_comments(key):
    plain = "# comment\nNAME=app\nEMPTY=\nSECRET=abc\n"
    encrypted = encrypt_env(plain, key)
    assert "# comment" in encrypted
    assert "abc" not in encrypted
    assert decrypt_env(encrypted, key) == plain


def test_key_encoding_roundtrip(key):
    assert decode_key(encode_key(key)) == key
    with pytest.raises(ValueError):
        decode_key("short")


def test_cli_roundtrip(tmp_path, capsys):
    key_file = tmp_path / "key.txt"
    env_file = tmp_path / ".env"
    enc_file = tmp_path / ".env.enc"
    out_file = tmp_path / "restored.env"
    env_file.write_text("TOKEN=abc123\n")
    assert main(["keygen", "--output", str(key_file)]) == 0
    assert (
        main(
            [
                "encrypt",
                "--key-file",
                str(key_file),
                "--input",
                str(env_file),
                "--output",
                str(enc_file),
            ]
        )
        == 0
    )
    assert "abc123" not in enc_file.read_text()
    assert (
        main(
            [
                "decrypt",
                "--key-file",
                str(key_file),
                "--input",
                str(enc_file),
                "--output",
                str(out_file),
            ]
        )
        == 0
    )
    assert out_file.read_text() == "TOKEN=abc123\n"
