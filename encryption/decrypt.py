import os
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encrypt import (
    _FILE_MAGIC,
    _HEADER_PREFIX_SIZE,
    _HEADER_SIZE,
    _NONCE_SIZE,
    _PBKDF2_ITERATIONS,
    _SALT_SIZE,
    _TAG_SIZE,
    _derive_key,
)

_DEFAULT_OUTPUT_DIRECTORY = Path(__file__).resolve().parents[1] / "decrypted_files"


def decrypt_file(
    file_path: str | os.PathLike[str],
    password: str,
    output_path: str | os.PathLike[str] | None = None,
    output_directory: str | os.PathLike[str] | None = None,
) -> Path:
    """Decrypt a `.enc` file after authenticating it and save the original file."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")

    encrypted_path = Path(file_path)
    if not encrypted_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {encrypted_path}")

    encrypted_data = encrypted_path.read_bytes()
    if len(encrypted_data) < _HEADER_SIZE + _TAG_SIZE:
        raise ValueError("Encrypted file is truncated or invalid.")

    header = encrypted_data[:_HEADER_SIZE]
    if header[:len(_FILE_MAGIC)] != _FILE_MAGIC:
        raise ValueError("Unsupported encrypted file format.")

    iterations = struct.unpack(
        ">I",
        header[len(_FILE_MAGIC):_HEADER_PREFIX_SIZE],
    )[0]
    if iterations != _PBKDF2_ITERATIONS:
        raise ValueError("Unsupported PBKDF2 iteration count.")

    salt_start = _HEADER_PREFIX_SIZE
    nonce_start = salt_start + _SALT_SIZE
    salt = header[salt_start:nonce_start]
    nonce = header[nonce_start:_HEADER_SIZE]
    key = _derive_key(password, salt, iterations)

    try:
        payload = AESGCM(key).decrypt(
            nonce,
            encrypted_data[_HEADER_SIZE:],
            header,
        )
    except InvalidTag as error:
        raise ValueError(
            "Incorrect password or encrypted file has been modified."
        ) from error

    if len(payload) < 4:
        raise ValueError("Encrypted file payload is invalid.")

    filename_size = struct.unpack(">I", payload[:4])[0]
    filename_end = 4 + filename_size
    if filename_size == 0 or filename_end > len(payload):
        raise ValueError("Encrypted file filename is invalid.")

    try:
        original_filename = payload[4:filename_end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Encrypted file filename is invalid.") from error

    if (
        original_filename in {".", ".."}
        or "/" in original_filename
        or "\\" in original_filename
        or "\0" in original_filename
    ):
        raise ValueError("Encrypted file filename is invalid.")

    if output_path is not None and output_directory is not None:
        raise ValueError("Specify either output_path or output_directory, not both.")

    if output_path is not None:
        destination = Path(output_path)
    else:
        directory = (
            Path(output_directory)
            if output_directory is not None
            else _DEFAULT_OUTPUT_DIRECTORY
        )
        destination = directory / original_filename
    if destination.resolve() == encrypted_path.resolve():
        raise ValueError("Output path must differ from the encrypted file.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with destination.open("xb") as output_file:
            created = True
            output_file.write(payload[filename_end:])
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise

    return destination