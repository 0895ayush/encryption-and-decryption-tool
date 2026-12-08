import os
import secrets
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_FILE_MAGIC = b"FET2"
_SALT_SIZE = 16
_NONCE_SIZE = 12
_KEY_SIZE = 32
_TAG_SIZE = 16
_PBKDF2_ITERATIONS = 600_000
_HEADER_PREFIX_SIZE = len(_FILE_MAGIC) + 4
_HEADER_SIZE = _HEADER_PREFIX_SIZE + _SALT_SIZE + _NONCE_SIZE


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 256-bit AES key from a password and per-file salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(file_path: str | os.PathLike[str], password: str) -> Path:
    """Encrypt a file with AES-256-GCM and write a versioned `.enc` file."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    source = Path(file_path)
    if not source.is_file():
        raise FileNotFoundError(f"File not found: {source}")
    if source.suffix.lower() == ".enc":
        raise ValueError("The input file already has an .enc extension.")

    destination = source.with_suffix(".enc")
    plaintext = source.read_bytes()
    filename = source.name.encode("utf-8")
    payload = struct.pack(">I", len(filename)) + filename + plaintext

    salt = secrets.token_bytes(_SALT_SIZE)
    nonce = secrets.token_bytes(_NONCE_SIZE)
    prefix = _FILE_MAGIC + struct.pack(">I", _PBKDF2_ITERATIONS)
    header = prefix + salt + nonce
    key = _derive_key(password, salt, _PBKDF2_ITERATIONS)
    ciphertext = AESGCM(key).encrypt(nonce, payload, header)
    encrypted_data = header + ciphertext

    created = False
    try:
        with destination.open("xb") as output_file:
            created = True
            output_file.write(encrypted_data)
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise

    return destination