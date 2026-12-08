from io import BytesIO
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from app import create_app
from database.models import FileOperation, User, db
from encryption.encrypt import encrypt_file
from sqlalchemy import inspect as sqlalchemy_inspect


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.encrypted_folder = self.root / "encrypted"
        self.decrypted_folder = self.root / "decrypted"
        self.upload_folder = self.root / "uploads"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "INSTANCE_FOLDER": self.root / "instance",
                "SQLALCHEMY_DATABASE_URI": (
                    f"sqlite:///{(self.root / 'test.db').as_posix()}"
                ),
                "ENCRYPTED_FOLDER": self.encrypted_folder,
                "DECRYPTED_FOLDER": self.decrypted_folder,
                "UPLOAD_FOLDER": self.upload_folder,
                "RECENT_ACTIVITY_LIMIT": 6,
            }
        )
        self.client = self.app.test_client()
        self._register(self.client, "alice", "test password with 12 chars")
        with self.app.app_context():
            self.user_id = User.query.filter_by(username="alice").one().id
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.temporary_directory.cleanup()

    def _csrf_token(self, client, path: str) -> str:
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def _register(self, client, username: str, password: str) -> None:
        csrf_token = self._csrf_token(client, "/register")
        response = client.post(
            "/register",
            data={
                "csrf_token": csrf_token,
                "username": username,
                "password": password,
                "confirm_password": password,
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_database_creates_user_operation_and_settings_tables(self):
        with self.app.app_context():
            tables = set(sqlalchemy_inspect(db.engine).get_table_names())

        self.assertIn("users", tables)
        self.assertIn("file_operations", tables)
        self.assertIn("application_settings", tables)

    def test_existing_operation_table_is_migrated_without_losing_rows(self):
        legacy_path = self.root / "legacy.db"
        connection = sqlite3.connect(legacy_path)
        with connection:
            connection.execute(
                "CREATE TABLE file_operations ("
                "id INTEGER PRIMARY KEY, "
                "operation_type VARCHAR(16) NOT NULL, "
                "original_filename VARCHAR(255) NOT NULL, "
                "stored_filename VARCHAR(255) NOT NULL, "
                "created_at DATETIME NOT NULL)"
            )
            connection.execute(
                "INSERT INTO file_operations "
                "(operation_type, original_filename, stored_filename, created_at) "
                "VALUES (?, ?, ?, ?)",
                ("encrypt", "legacy.txt", "legacy.enc", "2026-01-01 00:00:00"),
            )
        connection.close()

        legacy_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "migration-test-secret",
                "INSTANCE_FOLDER": self.root / "legacy_instance",
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{legacy_path.as_posix()}",
            }
        )
        with legacy_app.app_context():
            legacy_engine = db.engine
            columns = {
                column["name"]
                for column in sqlalchemy_inspect(db.engine).get_columns(
                    "file_operations"
                )
            }
            legacy_operation = FileOperation.query.one()
            self.assertIn("user_id", columns)
            self.assertEqual(legacy_operation.original_filename, "legacy.txt")
            self.assertIsNone(legacy_operation.user_id)
            db.session.remove()
        legacy_engine.dispose()

    def test_login_is_required_and_invalid_credentials_are_generic(self):
        anonymous_client = self.app.test_client()
        response = anonymous_client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].startswith("/login"))

        csrf_token = self._csrf_token(anonymous_client, "/login")
        response = anonymous_client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "username": "alice",
                "password": "incorrect password",
            },
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn(
            "Invalid username or password.",
            response.get_data(as_text=True),
        )

    def test_login_and_logout_keep_redirects_local(self):
        dashboard_token = self._csrf_token(self.client, "/")
        logout_response = self.client.post(
            "/logout",
            data={"csrf_token": dashboard_token},
        )
        self.assertEqual(logout_response.status_code, 302)

        csrf_token = self._csrf_token(self.client, "/login")
        login_response = self.client.post(
            "/login?next=%2Fhistory",
            data={
                "csrf_token": csrf_token,
                "username": "alice",
                "password": "test password with 12 chars",
            },
        )
        self.assertEqual(login_response.status_code, 302)
        self.assertEqual(urlsplit(login_response.headers["Location"]).path, "/history")
        self.assertEqual(self.client.get("/history").status_code, 200)

        self.client.post(
            "/logout",
            data={"csrf_token": self._csrf_token(self.client, "/")},
        )
        csrf_token = self._csrf_token(self.client, "/login")
        unsafe_redirect = self.client.post(
            "/login?next=%2F%2Fevil.example",
            data={
                "csrf_token": csrf_token,
                "username": "alice",
                "password": "test password with 12 chars",
            },
        )
        self.assertEqual(urlsplit(unsafe_redirect.headers["Location"]).path, "/")

    def test_dashboard_renders_name_actions_and_empty_state(self):
        response = self.client.get("/")
        page = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("CipherVault", page)
        self.assertIn("alice", page)
        self.assertIn("Encrypt a file", page)
        self.assertIn("Decrypt a file", page)
        self.assertIn("Files encrypted", page)
        self.assertIn("Files decrypted", page)
        self.assertIn("No activity yet", page)

    def test_dashboard_counts_only_the_signed_in_users_operations(self):
        with self.app.app_context():
            db.session.add_all(
                [
                    FileOperation(
                        user_id=self.user_id,
                        operation_type="encrypt",
                        original_filename="record.txt",
                        stored_filename="record.enc",
                    ),
                    FileOperation(
                        user_id=self.user_id,
                        operation_type="decrypt",
                        original_filename="restored.txt",
                        stored_filename="restored.txt",
                    ),
                    FileOperation(
                        operation_type="encrypt",
                        original_filename="another-user.txt",
                        stored_filename="other.enc",
                    ),
                ]
            )
            db.session.commit()

        response = self.client.get("/")
        page = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn(">1</div>\n            <div class=\"stat-label\">Files encrypted", page)
        self.assertIn(">1</div>\n            <div class=\"stat-label\">Files decrypted", page)
        self.assertIn("record.txt", page)
        self.assertIn("restored.txt", page)
        self.assertNotIn("another-user.txt", page)

    def test_encryption_and_decryption_downloads_are_recorded(self):
        encrypt_csrf = self._csrf_token(self.client, "/encrypt")
        encrypted_response = self.client.post(
            "/encrypt",
            data={
                "csrf_token": encrypt_csrf,
                "file": (BytesIO(b"Confidential file contents"), "report.txt"),
                "password": "test password",
                "confirm_password": "",
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(encrypted_response.status_code, 302)
        encrypt_id = int(urlsplit(encrypted_response.headers["Location"]).path.rsplit("/", 1)[1])
        encrypted_download = self.client.get(encrypted_response.headers["Location"])
        self.assertEqual(encrypted_download.status_code, 200)
        encrypted_bytes = encrypted_download.get_data()
        encrypted_download.close()
        self.assertIn("attachment;", encrypted_download.headers["Content-Disposition"])

        decrypt_csrf = self._csrf_token(self.client, "/decrypt")
        decrypted_response = self.client.post(
            "/decrypt",
            data={
                "csrf_token": decrypt_csrf,
                "file": (BytesIO(encrypted_bytes), "report.enc"),
                "password": "test password",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(decrypted_response.status_code, 302)
        decrypt_id = int(urlsplit(decrypted_response.headers["Location"]).path.rsplit("/", 1)[1])
        decrypted_download = self.client.get(decrypted_response.headers["Location"])
        self.assertEqual(decrypted_download.status_code, 200)
        self.assertEqual(
            decrypted_download.get_data(),
            b"Confidential file contents",
        )
        self.assertIn("filename=report.txt", decrypted_download.headers["Content-Disposition"])
        decrypted_download.close()

        with self.app.app_context():
            operations = (
                FileOperation.query
                .filter_by(user_id=self.user_id)
                .order_by(FileOperation.id.asc())
                .all()
            )
            self.assertEqual(
                [operation.operation_type for operation in operations],
                ["encrypt", "decrypt"],
            )
            self.assertEqual(operations[0].original_filename, "report.txt")
            self.assertTrue(operations[0].stored_filename.endswith(".enc"))
            self.assertEqual(operations[1].stored_filename, "report.txt")

        dashboard = self.client.get("/").get_data(as_text=True)
        history_response = self.client.get("/history")
        history = history_response.get_data(as_text=True)
        self.assertIn(">1</div>\n            <div class=\"stat-label\">Files encrypted", dashboard)
        self.assertIn("report.txt", dashboard)
        self.assertEqual(history_response.status_code, 200)
        self.assertIn("Operation history", history)
        self.assertIn("Encrypted", history)
        self.assertIn("Decrypted", history)
        self.assertNotEqual(encrypt_id, decrypt_id)

    def test_download_is_not_available_to_another_account(self):
        csrf_token = self._csrf_token(self.client, "/encrypt")
        response = self.client.post(
            "/encrypt",
            data={
                "csrf_token": csrf_token,
                "file": (BytesIO(b"private"), "private.txt"),
                "password": "test password",
                "confirm_password": "",
            },
            content_type="multipart/form-data",
        )
        operation_id = int(urlsplit(response.headers["Location"]).path.rsplit("/", 1)[1])

        other_client = self.app.test_client()
        self._register(other_client, "bob", "another password 123")
        unauthorized_download = other_client.get(f"/download/{operation_id}")
        self.assertEqual(unauthorized_download.status_code, 404)

        other_history = other_client.get("/history").get_data(as_text=True)
        other_dashboard = other_client.get("/").get_data(as_text=True)
        self.assertNotIn("private.txt", other_history)
        self.assertIn(">0</div>\n            <div class=\"stat-label\">Files encrypted", other_dashboard)

    def test_uploaded_path_filename_is_sanitized(self):
        csrf_token = self._csrf_token(self.client, "/encrypt")
        response = self.client.post(
            "/encrypt",
            data={
                "csrf_token": csrf_token,
                "file": (BytesIO(b"private"), "../../outside.txt"),
                "password": "test password",
                "confirm_password": "",
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            operation = FileOperation.query.filter_by(
                user_id=self.user_id,
                operation_type="encrypt",
            ).one()
            self.assertEqual(operation.original_filename, "outside.txt")
        self.assertTrue(
            (self.encrypted_folder / str(self.user_id) / operation.stored_filename).is_file()
        )

    def test_password_confirmation_mismatch_is_rejected(self):
        csrf_token = self._csrf_token(self.client, "/encrypt")
        response = self.client.post(
            "/encrypt",
            data={
                "csrf_token": csrf_token,
                "file": (BytesIO(b"contents"), "report.txt"),
                "password": "first password",
                "confirm_password": "different password",
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("The passwords do not match.", response.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(
                FileOperation.query.filter_by(user_id=self.user_id).count(),
                0,
            )
        self.assertFalse((self.encrypted_folder / str(self.user_id)).exists())

    def test_csrf_and_upload_size_limits_are_enforced(self):
        missing_csrf_response = self.client.post(
            "/encrypt",
            data={
                "file": (BytesIO(b"contents"), "file.txt"),
                "password": "test password",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(missing_csrf_response.status_code, 400)

        csrf_token = self._csrf_token(self.client, "/encrypt")
        self.app.config["MAX_CONTENT_LENGTH"] = 128
        too_large_response = self.client.post(
            "/encrypt",
            data={
                "csrf_token": csrf_token,
                "file": (BytesIO(b"x" * 512), "large.txt"),
                "password": "test password",
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(too_large_response.status_code, 413)

    def test_wrong_password_does_not_save_or_record_a_decryption(self):
        encrypted_source = self.root / "source.txt"
        encrypted_source.write_bytes(b"contents")
        encrypted = encrypt_file(encrypted_source, "right password")
        csrf_token = self._csrf_token(self.client, "/decrypt")

        response = self.client.post(
            "/decrypt",
            data={
                "csrf_token": csrf_token,
                "file": (BytesIO(encrypted.read_bytes()), "source.enc"),
                "password": "wrong password",
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "Incorrect password or encrypted file has been modified.",
            response.get_data(as_text=True),
        )
        self.assertFalse((self.decrypted_folder / str(self.user_id)).exists())
        with self.app.app_context():
            self.assertEqual(
                FileOperation.query.filter_by(user_id=self.user_id).count(),
                0,
            )

    def test_usernames_and_registration_passwords_are_validated(self):
        another_client = self.app.test_client()
        csrf_token = self._csrf_token(another_client, "/register")
        response = another_client.post(
            "/register",
            data={
                "csrf_token": csrf_token,
                "username": "invalid username",
                "password": "short",
                "confirm_password": "short",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Username must be 3-32 characters", response.get_data(as_text=True))
        short_password_response = another_client.post(
            "/register",
            data={
                "csrf_token": csrf_token,
                "username": "charlie",
                "password": "short",
                "confirm_password": "short",
            },
        )
        self.assertEqual(short_password_response.status_code, 400)
        self.assertIn(
            "Password must be at least 12 characters.",
            short_password_response.get_data(as_text=True),
        )


if __name__ == "__main__":
    unittest.main()
