import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.encrypt import (
    _FILE_MAGIC,
    _HEADER_PREFIX_SIZE,
    _HEADER_SIZE,
    _NONCE_SIZE,
    _SALT_SIZE,
    _derive_key,
    encrypt_file,
)


class EncryptFileTests(unittest.TestCase):
    def test_encrypt_file_can_be_decrypted_with_stored_parameters(self):
        plaintext = b"Student Name: Rahul\nRoll Number: 101"
        password = "correct horse battery staple"

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "student_record.txt"
            source.write_bytes(plaintext)

            encrypted_path = encrypt_file(source, password)

            encrypted_data = encrypted_path.read_bytes()
            header = encrypted_data[:_HEADER_SIZE]
            self.assertEqual(encrypted_path, source.with_suffix(".enc"))
            self.assertEqual(header[:4], _FILE_MAGIC)

            iterations = struct.unpack(">I", header[4:_HEADER_PREFIX_SIZE])[0]
            salt_start = _HEADER_PREFIX_SIZE
            nonce_start = salt_start + _SALT_SIZE
            salt = header[salt_start:nonce_start]
            nonce = header[nonce_start:_HEADER_SIZE]
            self.assertEqual(len(nonce), _NONCE_SIZE)

            key = _derive_key(password, salt, iterations)
            payload = AESGCM(key).decrypt(
                nonce,
                encrypted_data[_HEADER_SIZE:],
                header,
            )
            filename_size = struct.unpack(">I", payload[:4])[0]
            filename = payload[4:4 + filename_size].decode("utf-8")
            decrypted = payload[4 + filename_size:]
            self.assertEqual(filename, source.name)
            self.assertEqual(decrypted, plaintext)
            self.assertEqual(source.read_bytes(), plaintext)

    def test_each_encryption_uses_fresh_salt_and_nonce(self):
        with tempfile.TemporaryDirectory() as directory:
            first_source = Path(directory) / "first.txt"
            second_source = Path(directory) / "second.txt"
            first_source.write_bytes(b"first")
            second_source.write_bytes(b"second")
            random_values = [
                b"a" * _SALT_SIZE,
                b"b" * _NONCE_SIZE,
                b"c" * _SALT_SIZE,
                b"d" * _NONCE_SIZE,
            ]

            with patch(
                "encryption.encrypt.secrets.token_bytes",
                side_effect=random_values,
            ) as random_bytes:
                first = encrypt_file(first_source, "password").read_bytes()
                second = encrypt_file(second_source, "password").read_bytes()

            self.assertEqual(random_bytes.call_count, 4)
            salt_slice = slice(_HEADER_PREFIX_SIZE, _HEADER_PREFIX_SIZE + _SALT_SIZE)
            nonce_slice = slice(_HEADER_PREFIX_SIZE + _SALT_SIZE, _HEADER_SIZE)
            self.assertNotEqual(first[salt_slice], second[salt_slice])
            self.assertNotEqual(first[nonce_slice], second[nonce_slice])

    def test_modified_ciphertext_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"authenticated data")
            encrypted = bytearray(encrypt_file(source, "password").read_bytes())

            header = bytes(encrypted[:_HEADER_SIZE])
            iterations = struct.unpack(">I", header[4:_HEADER_PREFIX_SIZE])[0]
            salt_start = _HEADER_PREFIX_SIZE
            nonce_start = salt_start + _SALT_SIZE
            salt = header[salt_start:nonce_start]
            nonce = header[nonce_start:_HEADER_SIZE]
            key = _derive_key("password", salt, iterations)
            encrypted[-1] ^= 1

            with self.assertRaises(InvalidTag):
                AESGCM(key).decrypt(nonce, bytes(encrypted[_HEADER_SIZE:]), header)

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"record")
            output = source.with_suffix(".enc")
            output.write_bytes(b"keep existing contents")

            with self.assertRaises(FileExistsError):
                encrypt_file(source, "password")

            self.assertEqual(output.read_bytes(), b"keep existing contents")

    def test_rejects_empty_password(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"record")

            with self.assertRaises(ValueError):
                encrypt_file(source, "")

    def test_rejects_files_with_enc_extension(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.enc"
            source.write_bytes(b"already encrypted")

            with self.assertRaises(ValueError):
                encrypt_file(source, "password")


if __name__ == "__main__":
    unittest.main()