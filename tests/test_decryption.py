import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from encryption.decrypt import decrypt_file
from encryption.encrypt import encrypt_file


class DecryptFileTests(unittest.TestCase):
    def test_decrypt_file_restores_contents_and_filename(self):
        plaintext = b"Student Name: Rahul\nRoll Number: 101"

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "student_record.txt"
            source.write_bytes(plaintext)
            encrypted = encrypt_file(source, "correct password")
            output = Path(directory) / "restored" / source.name

            decrypted = decrypt_file(encrypted, "correct password", output)

            self.assertEqual(decrypted, output)
            self.assertEqual(decrypted.read_bytes(), plaintext)

    def test_default_output_uses_decrypted_files_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"secret contents")
            encrypted = encrypt_file(source, "password")
            output_directory = Path(directory) / "decrypted_files"

            with patch(
                "encryption.decrypt._DEFAULT_OUTPUT_DIRECTORY",
                output_directory,
            ):
                output = decrypt_file(encrypted, "password")

            self.assertEqual(output, output_directory / source.name)
            self.assertEqual(output.read_bytes(), b"secret contents")

    def test_wrong_password_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"secret contents")
            encrypted = encrypt_file(source, "correct password")
            output = Path(directory) / "restored.txt"

            with self.assertRaisesRegex(ValueError, "Incorrect password"):
                decrypt_file(encrypted, "wrong password", output)

            self.assertFalse(output.exists())

    def test_modified_file_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"secret contents")
            encrypted = encrypt_file(source, "password")
            encrypted_bytes = bytearray(encrypted.read_bytes())
            encrypted_bytes[-1] ^= 1
            encrypted.write_bytes(encrypted_bytes)
            output = Path(directory) / "restored.txt"

            with self.assertRaisesRegex(ValueError, "Incorrect password"):
                decrypt_file(encrypted, "password", output)

            self.assertFalse(output.exists())

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "record.txt"
            source.write_bytes(b"secret contents")
            encrypted = encrypt_file(source, "password")
            output = Path(directory) / "restored.txt"
            output.write_bytes(b"keep existing contents")

            with self.assertRaises(FileExistsError):
                decrypt_file(encrypted, "password", output)

            self.assertEqual(output.read_bytes(), b"keep existing contents")


if __name__ == "__main__":
    unittest.main()