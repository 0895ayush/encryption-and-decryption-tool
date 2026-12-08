# CipherVault

CipherVault is a local Flask application for password-based file encryption and
decryption. It uses AES-256-GCM for authenticated encryption and keeps each
account's operation history and saved outputs separate.

**Live demo:** [Open CipherVault](https://ciphervault-demo.onrender.com) and
create an account to try it. This is a sample-only demo; accounts and files may
be lost when the free service restarts.

## Screenshots

| Dashboard | Encrypt a file |
| --- | --- |
| ![CipherVault dashboard](docs/screenshots/dashboard.png) | ![Encrypt form](docs/screenshots/encrypt.png) |

| Decrypt a file | Operation history |
| --- | --- |
| ![Decrypt form](docs/screenshots/decrypt.png) | ![Operation history](docs/screenshots/history.png) |

## Features

- AES-256-GCM encryption with authentication against tampering.
- A new random salt and 12-byte nonce for each encryption.
- Per-account login, operation history, and output downloads.
- CSRF protection, sanitized filenames, and a 16 MiB upload-request limit.
- Successful operations are saved locally and can be downloaded again.
- Decryption verifies the authentication tag before writing any plaintext.

## Install and run

Requirements: Python 3.11 or newer and Windows PowerShell (the commands below
use PowerShell syntax).

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000), create an account, and use
the dashboard to encrypt or decrypt files. For stable sessions between server
restarts, set a private `SECRET_KEY` environment variable before starting the
app:

```powershell
$env:SECRET_KEY = "replace-with-a-long-random-secret"
python app.py
```

The built-in Flask server is for local development, not production deployment.
The SQLite database is created at `instance/database.db`. Encryption outputs,
decryption outputs, and temporary uploads are stored locally under their
respective folders and are excluded from Git.

## Deploy a sample demo to Render

The repository includes a Render Blueprint in `render.yaml`. To create a
public demo:

1. Sign in to [Render](https://render.com) and choose **New → Blueprint**.
2. Connect GitHub and select
   [`0895ayush/encryption-and-decryption-tool`](https://github.com/0895ayush/encryption-and-decryption-tool).
3. Review the `ciphervault-demo` service and deploy it using the configured
   free plan. Render generates the `SECRET_KEY` for the service.
4. Open the `onrender.com` URL shown on the service page.

This Blueprint intentionally uses Render's ephemeral filesystem to avoid
requiring a paid persistent disk. The SQLite database, accounts, and saved
outputs can be lost when the service restarts or redeploys. The app receives
uploaded files and passwords on the server and processes them there; use only
synthetic demo files, never confidential data. The free service may sleep when
idle and take time to wake up. This setup is for demonstration, not production
storage.

## Encryption and decryption

### Encryption

1. The app reads the selected file as bytes and generates a fresh 16-byte salt
   and 12-byte nonce.
2. PBKDF2-HMAC-SHA256 derives a 256-bit key from the password and salt
   (600,000 iterations).
3. AES-GCM encrypts the file and authenticated filename. The format header,
   salt, nonce, and ciphertext with its authentication tag are written to a
   versioned `.enc` file.

### Decryption

1. The app reads the format header, salt, nonce, and ciphertext from the `.enc`
   file.
2. It derives the same key from the supplied password and stored salt.
3. AES-GCM verifies the authentication tag while decrypting. A wrong password
   or modified file is rejected, and no plaintext output is created.
4. Only after successful authentication is the original filename and data
   written to the account's decrypted-files folder.

Passwords and file contents are not stored in the database. Keep a backup of
the original password: encrypted files cannot be recovered if it is lost.

The encryption functions can also be used directly:

```python
from getpass import getpass

from encryption.decrypt import decrypt_file
from encryption.encrypt import encrypt_file

encrypted_path = encrypt_file("student_record.txt", getpass("Password: "))
restored_path = decrypt_file(encrypted_path, getpass("Password: "))
```

## Tests

Run the test suite from the project directory:

```powershell
python -m unittest discover -s tests -v
```

## Project demonstration

A short, silent visual walkthrough of the dashboard, encryption, decryption, and
history pages is available at
[`docs/cipher-vault-demo.mp4`](docs/cipher-vault-demo.mp4).

## Project structure

```text
app.py
config.py
requirements.txt
encryption/
  encrypt.py
  decrypt.py
database/
  models.py
templates/
  index.html
  login.html
  register.html
  encrypt.html
  decrypt.html
  history.html
static/
  css/style.css
  js/script.js
docs/
  screenshots/
tests/
  test_dashboard.py
  test_encryption.py
  test_decryption.py
```
