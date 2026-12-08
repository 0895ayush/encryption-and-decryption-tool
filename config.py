import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE_DIR)).expanduser().resolve()
INSTANCE_FOLDER = DATA_DIR / "instance"
DATABASE_PATH = INSTANCE_FOLDER / "database.db"
SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH.as_posix()}"
SQLALCHEMY_TRACK_MODIFICATIONS = False
SECRET_KEY = os.environ.get("SECRET_KEY")
MAX_CONTENT_LENGTH = 16 * 1024 * 1024
MAX_PASSWORD_LENGTH = 1024
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "").lower() in {
    "1",
    "true",
    "yes",
}
ENCRYPTED_FOLDER = DATA_DIR / "encrypted_files"
DECRYPTED_FOLDER = DATA_DIR / "decrypted_files"
UPLOAD_FOLDER = DATA_DIR / "uploads"
RECENT_ACTIVITY_LIMIT = 6