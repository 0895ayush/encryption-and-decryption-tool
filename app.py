import hmac
import re
import secrets
import shutil
import tempfile
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from flask import (
    Flask,
    abort,
    g,
    redirect,
    render_template,
    request,
    session,
    send_file,
    url_for,
)
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

import config as default_config
from database.models import FileOperation, User, db
from encryption.decrypt import decrypt_file
from encryption.encrypt import encrypt_file


def _render_tool_page(template: str, error: str, status: int = 400):
    return render_template(template, error=error), status


def _copy_file_exclusive(source: Path, destination: Path) -> None:
    """Copy an output without overwriting an existing file or leaving partial data."""
    created = False
    try:
        with destination.open("xb") as destination_file:
            created = True
            with source.open("rb") as source_file:
                shutil.copyfileobj(source_file, destination_file)
    except OSError:
        if created:
            destination.unlink(missing_ok=True)
        raise


def _migrate_operation_ownership(app: Flask) -> None:
    """Add account ownership to legacy operation tables without claiming old rows."""
    with app.app_context():
        inspector = inspect(db.engine)
        if "file_operations" not in inspector.get_table_names():
            return
        columns = {
            column["name"]
            for column in inspector.get_columns("file_operations")
        }
        with db.engine.begin() as connection:
            if "user_id" not in columns:
                connection.exec_driver_sql(
                    "ALTER TABLE file_operations "
                    "ADD COLUMN user_id INTEGER REFERENCES users(id)"
                )
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_file_operations_user_id "
                "ON file_operations (user_id)"
            )


def _safe_redirect_target(target: str) -> bool:
    """Accept only local redirect targets to prevent open-redirect attacks."""
    parsed = urlsplit(target)
    return (
        target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
        and not parsed.scheme
        and not parsed.netloc
    )


def login_required(view):
    """Redirect anonymous visitors away from account-protected views."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            return redirect(url_for("login_page", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)

    return wrapped


def create_app(test_config: dict | None = None) -> Flask:
    """Configure the Flask application, initialize its database, and register routes."""
    app = Flask(__name__)
    app.config.from_object(default_config)
    if test_config is not None:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = secrets.token_hex(32)

    Path(app.config["INSTANCE_FOLDER"]).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()
    _migrate_operation_ownership(app)

    @app.before_request
    def load_user_and_check_csrf():
        """Load the signed-in account and validate every submitted form token."""
        user_id = session.get("user_id")
        g.current_user = db.session.get(User, user_id) if isinstance(user_id, int) else None
        if user_id is not None and g.current_user is None:
            session.clear()

        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        if request.method == "POST":
            submitted_token = request.form.get("csrf_token", "")
            expected_token = session.get("csrf_token", "")
            if not submitted_token or not hmac.compare_digest(
                submitted_token,
                expected_token,
            ):
                abort(400, description="Invalid or missing CSRF token.")

    @app.context_processor
    def inject_template_state():
        return {
            "current_user": g.get("current_user"),
            "csrf_token": session.get("csrf_token", ""),
        }

    @app.errorhandler(RequestEntityTooLarge)
    def handle_large_upload(_error):
        template = {
            "encrypt_page": "encrypt.html",
            "decrypt_page": "decrypt.html",
        }.get(request.endpoint)
        if template is None:
            return "Request exceeds the configured upload limit.", 413
        limit_mib = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        return _render_tool_page(
            template,
            f"Upload request exceeds the {limit_mib} MiB limit.",
            413,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register_page():
        """Create an account after validating its username and password."""
        if g.current_user is not None:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("register.html")

        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")

        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
            return _render_tool_page(
                "register.html",
                "Username must be 3-32 characters: letters, numbers, '.', '_' or '-'.",
            )
        if len(password) < 12:
            return _render_tool_page(
                "register.html",
                "Password must be at least 12 characters.",
            )
        if len(password) > app.config["MAX_PASSWORD_LENGTH"]:
            return _render_tool_page(
                "register.html",
                "Password is too long.",
            )
        if password != confirmation:
            return _render_tool_page("register.html", "The passwords do not match.")
        if User.query.filter_by(username=username).first() is not None:
            return _render_tool_page("register.html", "That username is already taken.")

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return _render_tool_page("register.html", "That username is already taken.")

        session.clear()
        session["user_id"] = user.id
        session["csrf_token"] = secrets.token_urlsafe(32)
        return redirect(url_for("dashboard"))

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        """Authenticate an account and honor only safe local return URLs."""
        if g.current_user is not None:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")

        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if (
            user is None
            or len(password) > app.config["MAX_PASSWORD_LENGTH"]
            or not user.check_password(password)
        ):
            return _render_tool_page(
                "login.html",
                "Invalid username or password.",
                401,
            )

        next_target = request.args.get("next", "")
        session.clear()
        session["user_id"] = user.id
        session["csrf_token"] = secrets.token_urlsafe(32)
        if _safe_redirect_target(next_target):
            return redirect(next_target)
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    @login_required
    def logout():
        """Clear the authenticated session."""
        session.clear()
        return redirect(url_for("login_page"))

    @app.get("/")
    @login_required
    def dashboard():
        """Show operation totals and recent activity for the current account."""
        user_id = g.current_user.id
        encrypted_count = FileOperation.query.filter_by(
            user_id=user_id,
            operation_type="encrypt",
        ).count()
        decrypted_count = FileOperation.query.filter_by(
            user_id=user_id,
            operation_type="decrypt",
        ).count()
        operations = (
            FileOperation.query
            .filter_by(user_id=user_id)
            .order_by(FileOperation.created_at.desc(), FileOperation.id.desc())
            .limit(app.config["RECENT_ACTIVITY_LIMIT"])
            .all()
        )
        recent_activities = [
            {
                "action": "Encrypted" if item.operation_type == "encrypt" else "Decrypted",
                "name": item.original_filename,
                "timestamp": item.created_at,
                "kind": item.operation_type,
            }
            for item in operations
        ]
        return render_template(
            "index.html",
            encrypted_count=encrypted_count,
            decrypted_count=decrypted_count,
            recent_activities=recent_activities,
        )

    @app.route("/encrypt", methods=["GET", "POST"])
    @login_required
    def encrypt_page():
        """Encrypt a validated upload and record it under the current account."""
        if request.method == "GET":
            return render_template("encrypt.html")

        uploaded_file = request.files.get("file")
        filename = secure_filename(uploaded_file.filename or "") if uploaded_file else ""
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")

        if not filename:
            return _render_tool_page("encrypt.html", "Select a file to encrypt.")
        if not password:
            return _render_tool_page("encrypt.html", "Enter an encryption password.")
        if len(password) > app.config["MAX_PASSWORD_LENGTH"]:
            return _render_tool_page("encrypt.html", "Password is too long.")
        if confirmation and confirmation != password:
            return _render_tool_page("encrypt.html", "The passwords do not match.")

        user_id = g.current_user.id
        upload_folder = Path(app.config["UPLOAD_FOLDER"]) / str(user_id)
        encrypted_folder = Path(app.config["ENCRYPTED_FOLDER"]) / str(user_id)
        upload_folder.mkdir(parents=True, exist_ok=True)
        encrypted_folder.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(dir=upload_folder) as temporary_directory:
                source = Path(temporary_directory) / filename
                uploaded_file.save(source)
                encrypted_path = encrypt_file(source, password)

                download_name = f"{Path(filename).stem}_{uuid4().hex[:8]}.enc"
                stored_path = encrypted_folder / download_name
                _copy_file_exclusive(encrypted_path, stored_path)
        except (OSError, ValueError) as error:
            return _render_tool_page("encrypt.html", str(error))

        operation = FileOperation(
            user_id=user_id,
            operation_type="encrypt",
            original_filename=filename,
            stored_filename=download_name,
        )
        db.session.add(operation)
        db.session.commit()
        return redirect(url_for("download_file", operation_id=operation.id))

    @app.route("/decrypt", methods=["GET", "POST"])
    @login_required
    def decrypt_page():
        """Authenticate and decrypt an upload before recording the result."""
        if request.method == "GET":
            return render_template("decrypt.html")

        uploaded_file = request.files.get("file")
        filename = secure_filename(uploaded_file.filename or "") if uploaded_file else ""
        password = request.form.get("password", "")

        if not filename or Path(filename).suffix.lower() != ".enc":
            return _render_tool_page(
                "decrypt.html",
                "Select a valid .enc file to decrypt.",
            )
        if not password:
            return _render_tool_page("decrypt.html", "Enter the file's password.")
        if len(password) > app.config["MAX_PASSWORD_LENGTH"]:
            return _render_tool_page("decrypt.html", "Password is too long.")

        user_id = g.current_user.id
        upload_folder = Path(app.config["UPLOAD_FOLDER"]) / str(user_id)
        decrypted_folder = Path(app.config["DECRYPTED_FOLDER"]) / str(user_id)
        upload_folder.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(dir=upload_folder) as temporary_directory:
                encrypted_path = Path(temporary_directory) / filename
                uploaded_file.save(encrypted_path)
                decrypted_path = decrypt_file(
                    encrypted_path,
                    password,
                    output_directory=decrypted_folder,
                )
        except (OSError, ValueError) as error:
            return _render_tool_page("decrypt.html", str(error))

        operation = FileOperation(
            user_id=user_id,
            operation_type="decrypt",
            original_filename=decrypted_path.name,
            stored_filename=decrypted_path.name,
        )
        db.session.add(operation)
        db.session.commit()
        return redirect(url_for("download_file", operation_id=operation.id))

    @app.get("/download/<int:operation_id>")
    @login_required
    def download_file(operation_id: int):
        """Serve an output only when its operation belongs to the current account."""
        operation = FileOperation.query.filter_by(
            id=operation_id,
            user_id=g.current_user.id,
        ).first_or_404()
        if operation.operation_type == "encrypt":
            folder = Path(app.config["ENCRYPTED_FOLDER"]) / str(g.current_user.id)
            download_name = operation.stored_filename
        elif operation.operation_type == "decrypt":
            folder = Path(app.config["DECRYPTED_FOLDER"]) / str(g.current_user.id)
            download_name = operation.original_filename
        else:
            abort(404)

        stored_filename = operation.stored_filename
        if (
            not stored_filename
            or stored_filename in {".", ".."}
            or "/" in stored_filename
            or "\\" in stored_filename
            or ":" in stored_filename
            or any(ord(character) < 32 for character in stored_filename)
        ):
            abort(404)

        root = folder.resolve()
        output_path = (folder / stored_filename).resolve()
        if output_path.parent != root or not output_path.is_file():
            abort(404)
        return send_file(
            output_path,
            as_attachment=True,
            download_name=download_name,
        )

    @app.get("/history")
    @login_required
    def history_page():
        """List only the current account's file operations."""
        operations = (
            FileOperation.query
            .filter_by(user_id=g.current_user.id)
            .order_by(FileOperation.created_at.desc(), FileOperation.id.desc())
            .all()
        )
        return render_template("history.html", operations=operations)

    return app


app = create_app()


if __name__ == "__main__":
    app.run()
