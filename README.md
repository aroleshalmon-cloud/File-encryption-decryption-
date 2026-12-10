
# File-encryption-decryption-
file encryption decryption tool
import os
import uuid

from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_from_directory, url_for)
from werkzeug.utils import secure_filename

import crypto_engine as engine
from models import AppSetting, FileOperation, User, db

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
STORAGE = os.path.join(BASE_DIR, "storage")
FOLDERS = {"encrypt": os.path.join(STORAGE, "encrypted"),
           "decrypt": os.path.join(STORAGE, "decrypted")}

DEFAULT_MIN_PASSWORD = 8

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", os.urandom(24).hex())
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "app.db")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024   # 50 MB per upload
db.init_app(app)

for folder in FOLDERS.values():
    os.makedirs(folder, exist_ok=True)


# ---------- helpers ----------

def current_user():
    """Version 1 is a single local user, as allowed in the project brief."""
    user = User.query.filter_by(username="local").first()
    if user is None:
        user = User(username="local")
        db.session.add(user)
        db.session.commit()
    return user


def get_setting(user, name, default):
    row = AppSetting.query.filter_by(user_id=user.id, setting_name=name).first()
    return row.setting_value if row else default


def min_password_length(user):
    try:
        return int(get_setting(user, "min_password_length", DEFAULT_MIN_PASSWORD))
    except ValueError:
        return DEFAULT_MIN_PASSWORD


def output_name(operation, original):
    """encrypt: report.pdf -> report.pdf.enc   decrypt: report.pdf.enc -> report.pdf"""
    if operation == "encrypt":
        return original + ".enc"
    if original.lower().endswith(".enc") and len(original) > 4:
        return original[:-4]
    return original + ".dec"


def log_operation(user, operation, original, status, size=None,
                  output=None, stored=None, error=None):
    """Save metadata about one attempt. Passwords and keys are never saved."""
    row = FileOperation(
        user_id=user.id, operation_type=operation, original_filename=original,
        output_filename=output, stored_filename=stored, file_size=size,
        status=status, error_message=error)
    db.session.add(row)
    db.session.commit()
    return row


def result_for(operation):
    """The finished operation to show a download button for (own files only)."""
    done = request.args.get("done", type=int)
    if not done:
        return None
    op = db.session.get(FileOperation, done)
    user = current_user()
    if (op and op.user_id == user.id and op.operation_type == operation
            and op.status == "success"):
        return op
    return None


def handle(operation):
    page = "encrypt_page" if operation == "encrypt" else "decrypt_page"
    user = current_user()
    upload = request.files.get("file")
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")

    if upload is None or upload.filename == "":
        flash("Choose a file first.", "danger")
        return redirect(url_for(page))

    original = secure_filename(upload.filename) or "file"
    data = upload.read()

    # Password validation
    if operation == "encrypt":
        minimum = min_password_length(user)
        if len(password) < minimum:
            flash(f"Use a password with at least {minimum} characters.", "danger")
            return redirect(url_for(page))
        if confirm and confirm != password:
            flash("The two passwords do not match.", "danger")
            return redirect(url_for(page))
    elif not password:
        flash("Enter the password used to encrypt this file.", "danger")
        return redirect(url_for(page))

    try:
        if operation == "encrypt":
            result = engine.encrypt_bytes(data, password)
        else:
            result = engine.decrypt_bytes(data, password)
    except engine.CryptoError as exc:
        flash(str(exc), "danger")
        log_operation(user, operation, original, "failed", len(data), error=str(exc))
        return redirect(url_for(page))

    shown = output_name(operation, original)
    stored = uuid.uuid4().hex[:12] + "_" + shown
    with open(os.path.join(FOLDERS[operation], stored), "wb") as fh:
        fh.write(result)

    row = log_operation(user, operation, original, "success", len(data), shown, stored)
    verb = "Encrypted" if operation == "encrypt" else "Decrypted"
    flash(f"{verb} {original}. Your file is ready to download.", "success")
    return redirect(url_for(page, done=row.id))


# ---------- routes ----------

@app.route("/")
def index():
    """Dashboard: totals, shortcuts and recent activity."""
    user = current_user()
    done = FileOperation.query.filter_by(user_id=user.id, status="success")
    encrypted = done.filter_by(operation_type="encrypt").count()
    decrypted = done.filter_by(operation_type="decrypt").count()
    recent = (FileOperation.query.filter_by(user_id=user.id)
              .order_by(FileOperation.created_at.desc()).limit(5).all())
    return render_template("index.html", recent=recent,
                           encrypted=encrypted, decrypted=decrypted)


@app.get("/encrypt")
def encrypt_page():
    user = current_user()
    return render_template("encrypt.html", result=result_for("encrypt"),
                           min_length=min_password_length(user))


@app.post("/encrypt")
def encrypt_route():
    return handle("encrypt")


@app.get("/decrypt")
def decrypt_page():
    return render_template("decrypt.html", result=result_for("decrypt"))


@app.post("/decrypt")
def decrypt_route():
    return handle("decrypt")


@app.route("/history")
def history():
    user = current_user()
    ops = (FileOperation.query.filter_by(user_id=user.id)
           .order_by(FileOperation.created_at.desc()).all())
    return render_template("history.html", ops=ops)


@app.route("/download/<int:op_id>")
def download(op_id):
    """Only the user who created an output file can download it."""
    user = current_user()
    op = db.session.get(FileOperation, op_id)
    if (op is None or op.user_id != user.id or op.status != "success"
            or not op.stored_filename):
        abort(404)
    folder = FOLDERS[op.operation_type]
    return send_from_directory(folder, op.stored_filename, as_attachment=True,
                               download_name=op.output_filename)


@app.route("/settings", methods=["GET", "POST"])
def settings():
    user = current_user()
    if request.method == "POST":
        raw = request.form.get("min_password_length", "")
        if not raw.isdigit() or not 8 <= int(raw) <= 64:
            flash("Enter a number between 8 and 64.", "danger")
        else:
            row = AppSetting.query.filter_by(
                user_id=user.id, setting_name="min_password_length").first()
            if row is None:
                row = AppSetting(user_id=user.id, setting_name="min_password_length",
                                 setting_value=raw)
                db.session.add(row)
            else:
                row.setting_value = raw
            db.session.commit()
            flash("Settings saved.", "success")
        return redirect(url_for("settings"))
    return render_template("settings.html", min_length=min_password_length(user))


@app.errorhandler(413)
def too_large(_):
    flash("That file is over the 50 MB limit.", "danger")
    return redirect(url_for("index"))


@app.template_filter("filesize")
def filesize(n):
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(debug=False)

"""AES-256-GCM file encryption with a password-derived key (PBKDF2-HMAC-SHA256).

Encrypted file layout (all bytes, no text encoding):

    MAGIC (5) | iterations (4, big-endian) | salt (16) | nonce (12) | ciphertext + GCM tag

The whole header is passed to AES-GCM as "associated data", so changing any
header byte, or any ciphertext byte, makes decryption fail the integrity check.
"""
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FENC1"
SALT_SIZE = 16
NONCE_SIZE = 12          # 96-bit nonce, the recommended size for GCM
KEY_SIZE = 32            # 32 bytes = 256-bit key
ITERATIONS = 600_000     # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000   # refuse absurd values from a tampered header
HEADER_SIZE = len(MAGIC) + 4 + SALT_SIZE + NONCE_SIZE
TAG_SIZE = 16


class CryptoError(Exception):
    """Base class for all errors raised by this module."""


class InvalidFileError(CryptoError):
    """The file is not something this tool encrypted (or is truncated)."""


class DecryptionError(CryptoError):
    """Wrong password, or the file was modified after encryption."""


def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    """Turn a password into a 256-bit key using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")
    salt = os.urandom(SALT_SIZE)      # new random salt for every file
    nonce = os.urandom(NONCE_SIZE)    # new random nonce for every file
    header = MAGIC + struct.pack(">I", ITERATIONS) + salt + nonce
    key = derive_key(password, salt, ITERATIONS)
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_SIZE + TAG_SIZE or not blob.startswith(MAGIC):
        raise InvalidFileError("This file was not encrypted with this tool.")

    pos = len(MAGIC)
    (iterations,) = struct.unpack(">I", blob[pos:pos + 4])
    pos += 4
    salt = blob[pos:pos + SALT_SIZE]
    pos += SALT_SIZE
    nonce = blob[pos:pos + NONCE_SIZE]
    header = blob[:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]

    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise InvalidFileError("The file header is damaged.")

    key = derive_key(password, salt, iterations)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        # Wrong password and tampered data look identical on purpose.
        raise DecryptionError(
            "Decryption failed. The password is wrong or the file was changed."
        ) from None

from datetime import datetime

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(150))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    operations = db.relationship("FileOperation", backref="user", lazy=True)
    settings = db.relationship("AppSetting", backref="user", lazy=True)


class FileOperation(db.Model):
    """One row per encrypt/decrypt attempt. Never stores passwords or keys."""
    __tablename__ = "file_operations"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    operation_type = db.Column(db.String(10), nullable=False)    # encrypt / decrypt
    original_filename = db.Column(db.String(255), nullable=False)
    output_filename = db.Column(db.String(255))                   # name shown to the user
    stored_filename = db.Column(db.String(300))                   # name on disk (unique)
    file_size = db.Column(db.Integer)                             # input size in bytes
    status = db.Column(db.String(10), nullable=False)             # success / failed
    error_message = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AppSetting(db.Model):
    __tablename__ = "application_settings"
    __table_args__ = (db.UniqueConstraint("user_id", "setting_name"),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    setting_name = db.Column(db.String(100), nullable=False)
    setting_value = db.Column(db.String(255), nullable=False)

# File Vault: File Encryption and Decryption Tool

## Project introduction
File Vault is a Flask web application that encrypts and decrypts files with a password. It uses AES-256-GCM for encryption and PBKDF2-HMAC-SHA256 to turn the password into a key, so no key is ever stored. Every operation is logged in a SQLite database, and a dashboard shows totals and recent activity.

## Problem statement
Confidential files such as documents, reports and images are easy to read if a laptop is lost, a drive is shared, or a file is emailed. Many beginners use encryption without understanding keys, salts or authentication. This project provides a simple tool that encrypts files safely and shows how the underlying cryptography works.

## Features
- Encrypt and decrypt any file type (text, PDF, images and more)
- Password-based key derivation with a random salt for every file
- Authenticated encryption: a wrong password or a modified file is detected and rejected
- Dashboard with total files encrypted, total files decrypted and recent activity
- Separate encryption and decryption pages, optional confirm-password field
- Operation history with download links for each output file
- Settings page for the minimum password length
- Input validation: filenames, file size (50 MB limit), empty password, unsupported files
- Downloads are limited to the user who created the file

## Technology stack
Python 3, Flask, Flask-SQLAlchemy, SQLite, HTML/CSS with Bootstrap 5, the `cryptography` library, Git and GitHub.

## Installation instructions
```bash
git clone <your-repository-url>
cd file-encryption-tool
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # macOS / Linux
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 in a browser. To run the unit tests: `python -m unittest test_crypto -v`

## Project structure
```
file-encryption-tool/
|-- app.py              Flask routes, validation, file handling, logging
|-- crypto_engine.py    AES-256-GCM encryption and PBKDF2 key derivation
|-- models.py           users, file_operations, application_settings tables
|-- templates/          base, index (dashboard), encrypt, decrypt, history, settings
|-- static/style.css    custom styling on top of Bootstrap
|-- test_crypto.py      unit tests for the cryptography engine
|-- TEST_CASES.md       manual test table with expected results
|-- requirements.txt
```

### Routes
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/encrypt` | Encryption page |
| POST | `/encrypt` | Encrypt selected file |
| GET | `/decrypt` | Decryption page |
| POST | `/decrypt` | Decrypt selected file |
| GET | `/history` | Activity history |
| GET | `/download/<id>` | Download an output file (owner only) |
| GET/POST | `/settings` | Minimum password length |

### Database
- `users`: id, username, email, created_at
- `file_operations`: id, user_id, operation_type, original_filename, output_filename, stored_filename, file_size, status, error_message, created_at
- `application_settings`: id, user_id, setting_name, setting_value

## Screenshots
Add your own screenshots here after running the app (dashboard, encryption page, decryption page, history, an error message):

```
!<img width="1425" height="683" alt="dashboard" src="https://github.com/user-attachments/assets/5c7409be-7b9b-42eb-b442-5814f44b9825" />
(screenshots/dashboard.png)
!<img width="1425" height="683" alt="encrypt" src="https://github.com/user-attachments/assets/e6615183-62d9-4221-a0e7-4d9c075cb3f6" />
(screenshots/encrypt.png)
!<img width="1425" height="683" alt="decrypt" src="https://github.com/user-attachments/assets/fe4fc7cc-2e42-4d09-ba5f-0e0852f7141c" />
(screenshots/decrypt.png)
!<img width="1425" height="683" alt="history" src="https://github.com/user-attachments/assets/37775ccf-b0f4-4561-875f-62e1714b3aee" />
(screenshots/history.png)
```

## How to use
1. Open the **Encrypt** page, choose a file, enter a password (and optionally confirm it), and click *Encrypt file*.
2. Download the `.enc` file that appears.
3. Open the **Decrypt** page, choose the `.enc` file, enter the same password, and click *Decrypt file*.
4. Download the restored file. Check **History** for every past operation.

## How the encryption works
1. A random 16-byte salt and a random 12-byte nonce are created for every file.
2. PBKDF2-HMAC-SHA256 (600,000 iterations) turns the password and salt into a 256-bit key.
3. AES-256-GCM encrypts the data and adds an authentication tag.
4. The `.enc` file stores: magic bytes, iteration count, salt, nonce, ciphertext and tag.
5. Decryption repeats the steps. If the password is wrong or even one byte changed, the tag check fails and nothing is written.

## Security considerations
- Passwords and keys are never stored or logged; the database holds only file metadata.
- Wrong password and tampered file give the same message, so attackers learn nothing extra.
- A new salt and nonce for every file means the same file encrypted twice gives different output.
- Filenames pass through `secure_filename`, and stored copies get a random prefix to avoid overwriting or path tricks.
- Uploads are capped at 50 MB because files are processed in memory.
- Set a fixed `SECRET_KEY` environment variable before any real deployment.

## Future enhancements
RSA key exchange, cloud storage integration, multi-user registration and login, encrypted file sharing, QR-based key sharing, file integrity verification reports, a password generator, an Android app, and chunked authenticated encryption for very large files.

Flask>=3.0
Flask-SQLAlchemy>=3.1
cryptography>=42.0

# Test cases

Run the app, perform each action, and fill in the Result column (Pass/Fail) with a screenshot reference.
"Unit test" means the case is already covered automatically by `python -m unittest test_crypto -v`.

| # | Test case | Expected result | Unit test | Result |
|---|---|---|---|---|
| 1 | Encrypt a TXT file | Encryption successful | round trip text | |
| 2 | Encrypt a PDF file | Encryption successful | round trip binary | |
| 3 | Encrypt an image | Encryption successful | round trip binary | |
| 4 | Decrypt with correct password | Original file restored (open it and compare) | round trip | |
| 5 | Decrypt with incorrect password | Error displayed | wrong password fails | |
| 6 | Decrypt modified ciphertext | Authentication failure | tampered ciphertext / header | |
| 7 | Select an unsupported file (a plain file on the decrypt page) | Appropriate error displayed | not our file, truncated file | |
| 8 | Select an empty file | Handled correctly (encrypts and decrypts back to an empty file) | empty file round trip | |
| 9 | Enter an empty password | Validation error | empty password rejected | |
| 10 | Encrypt the same file twice | Different encrypted outputs | unique salt and nonce | |
| 11 | Try a very large file (over 50 MB) | Application handles it safely with a clear message | none (web layer) | |

## Extra checks
- Confirm-password mismatch shows an error.
- A password shorter than the minimum in Settings is rejected.
- `/download/<id>` for an id that does not exist returns 404.

import os
import unittest

import crypto_engine as ce


class CryptoEngineTests(unittest.TestCase):
    def test_round_trip_text(self):
        data = b"Confidential: semester results"
        blob = ce.encrypt_bytes(data, "correct horse battery")
        self.assertNotIn(b"Confidential", blob)
        self.assertEqual(ce.decrypt_bytes(blob, "correct horse battery"), data)

    def test_round_trip_binary(self):
        data = os.urandom(300_000)
        blob = ce.encrypt_bytes(data, "pa$$w0rd-long")
        self.assertEqual(ce.decrypt_bytes(blob, "pa$$w0rd-long"), data)

    def test_unicode_password(self):
        blob = ce.encrypt_bytes(b"hello", "pässwörd-日本語")
        self.assertEqual(ce.decrypt_bytes(blob, "pässwörd-日本語"), b"hello")

    def test_wrong_password_fails(self):
        blob = ce.encrypt_bytes(b"secret", "right-password")
        with self.assertRaises(ce.DecryptionError):
            ce.decrypt_bytes(blob, "wrong-password")

    def test_tampered_ciphertext_fails(self):
        blob = bytearray(ce.encrypt_bytes(b"secret data", "right-password"))
        blob[-1] ^= 1
        with self.assertRaises(ce.DecryptionError):
            ce.decrypt_bytes(bytes(blob), "right-password")

    def test_tampered_header_fails(self):
        blob = bytearray(ce.encrypt_bytes(b"secret data", "right-password"))
        blob[10] ^= 1   # inside the salt
        with self.assertRaises(ce.DecryptionError):
            ce.decrypt_bytes(bytes(blob), "right-password")

    def test_not_our_file(self):
        with self.assertRaises(ce.InvalidFileError):
            ce.decrypt_bytes(b"just a plain text file, not encrypted at all", "x")

    def test_truncated_file(self):
        blob = ce.encrypt_bytes(b"secret", "right-password")
        with self.assertRaises(ce.InvalidFileError):
            ce.decrypt_bytes(blob[:20], "right-password")

    def test_unique_salt_and_nonce(self):
        a = ce.encrypt_bytes(b"same", "same-password")
        b = ce.encrypt_bytes(b"same", "same-password")
        self.assertNotEqual(a, b)

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            ce.encrypt_bytes(b"x", "")

    def test_large_file_round_trip(self):
        data = os.urandom(8 * 1024 * 1024)
        blob = ce.encrypt_bytes(data, "right-password")
        self.assertEqual(ce.decrypt_bytes(blob, "right-password"), data)

    def test_empty_file_round_trip(self):
        blob = ce.encrypt_bytes(b"", "right-password")
        self.assertEqual(ce.decrypt_bytes(blob, "right-password"), b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
