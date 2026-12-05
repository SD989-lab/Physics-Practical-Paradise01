from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
from flask import Flask, jsonify, make_response, request, send_file
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from werkzeug.exceptions import HTTPException

from migrations import apply_migrations

BASE_DIR = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "8003"))
HOST = os.environ.get("HOST", "127.0.0.1")
SESSION_SECONDS = 60 * 60 * 24 * 7
COOKIE_NAME = "physics_lab_session"
INITIAL_NEXT_PUBLIC_ID = 79
EMAIL_RE = re.compile(
    r"^[A-Z0-9.!#$%&'*+/=?_\x60{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$",
    re.I,
)
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{5,22}$")
SESSION_TIMES = frozenset({
    "8:00 AM", "9:00 AM", "10:00 AM", "11:00 AM", "12:00 PM",
    "1:00 PM", "2:00 PM", "3:00 PM", "4:00 PM", "5:00 PM",
})
ALLOWED_PRACTICALS = (
    {str(number) for number in range(1, 21)}
    | {"21.A", "21.B"}
    | {str(number) for number in range(22, 39)}
)
PRACTICAL_RATES = {1: 500, 2: 450, 3: 400, 4: 350, 5: 300}
FULL_PACKAGE_PER_STUDENT = 12_000
TOPIC_PHOTO_ASSETS = {
    "measurements-01.jpg", "measurements-02.jpg", "measurements-03.jpg",
    "measurements-04.jpg", "mechanics-01.jpg", "mechanics-02.jpg",
    "mechanics-03.jpg", "mechanics-04.jpg", "mechanics-05.jpg",
    "waves-01.jpg", "optics-01.jpg", "thermal-01.jpg", "thermal-02.jpg",
    "thermal-03.jpg", "current-electricity-01.jpg",
}

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 12_000


@contextmanager
def connect_db():
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not database_url:
        raise RuntimeError("DATABASE_URL is required. Set it to your PostgreSQL URL.")
    if database_url.startswith("postgres://"):
        database_url = "postgresql://" + database_url[len("postgres://"):]

    connection = psycopg.connect(
        database_url,
        row_factory=dict_row,
        prepare_threshold=None,
    )
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_db() -> None:
    with connect_db() as db:
        apply_migrations(db)


def calculate_session_cost(practicals: list[str], member_count: int) -> int:
    if set(practicals) == ALLOWED_PRACTICALS:
        return member_count * FULL_PACKAGE_PER_STUDENT
    return len(practicals) * member_count * PRACTICAL_RATES[member_count]


def public_student(row: dict) -> dict:
    return {
        "id": row["public_id"],
        "public_id": row["public_id"],
        "name": row["name"],
        "school": row["school"],
        "exam_year": row["exam_year"],
        "email": row["email"],
        "phone_number": row["phone_number"],
    }


def valid_phone_number(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return len(value) <= 24 and bool(PHONE_RE.fullmatch(value)) and 7 <= len(digits) <= 15


def new_public_id(db) -> str:
    row = db.execute(
        "SELECT next_value FROM student_id_sequence WHERE singleton=1 FOR UPDATE"
    ).fetchone()
    if not row:
        raise RuntimeError("The student ID sequence is missing; apply database migrations.")

    next_value = max(INITIAL_NEXT_PUBLIC_ID, row["next_value"])
    while True:
        candidate = f"3PGM {next_value:04d}"
        exists = db.execute(
            "SELECT 1 FROM students WHERE public_id=%s", (candidate,)
        ).fetchone()
        if not exists:
            break
        next_value += 1
    db.execute(
        "UPDATE student_id_sequence SET next_value=%s WHERE singleton=1",
        (next_value + 1,),
    )
    return candidate


def password_is_strong(password: str) -> bool:
    return (
        len(password) >= 8 and len(password) <= 128
        and bool(re.search(r"[a-z]", password))
        and bool(re.search(r"[A-Z]", password))
        and bool(re.search(r"\d", password))
        and bool(re.search(r"[^A-Za-z0-9]", password))
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=64
    )
    return "scrypt$16384$8$1$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "scrypt":
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p), dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def request_json() -> dict | None:
    if request.mimetype != "application/json":
        return None
    if request.content_length is None or not 0 < request.content_length <= 12_000:
        return None
    value = request.get_json(silent=True)
    return value if isinstance(value, dict) else None


def origin_is_same_site() -> bool:
    origin = request.headers.get("Origin")
    if not origin:
        return True
    parsed = urlsplit(origin)
    return parsed.scheme in ("http", "https") and parsed.netloc.lower() == request.host.lower()


def authenticated_student() -> dict | None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
    now = int(time.time())
    with connect_db() as db:
        db.execute("DELETE FROM sessions WHERE expires_at < %s", (now,))
        return db.execute(
            """
            SELECT s.id,s.public_id,s.name,s.school,s.exam_year,s.email,s.phone_number
            FROM students s JOIN sessions x ON x.student_id=s.id
            WHERE x.token_hash=%s AND x.expires_at >= %s
            """,
            (token_hash, now),
        ).fetchone()


def set_session_cookie(response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, token, max_age=SESSION_SECONDS, path="/",
        httponly=True, samesite="Strict",
        secure=os.environ.get("PHYSICS_LAB_SECURE_COOKIES") == "1",
    )


def clear_session_cookie(response) -> None:
    response.delete_cookie(
        COOKIE_NAME, path="/", httponly=True, samesite="Strict",
        secure=os.environ.get("PHYSICS_LAB_SECURE_COOKIES") == "1",
    )


@app.before_request
def reject_cross_site_api_writes():
    if (
        request.path.startswith("/api/")
        and request.method in ("POST", "PUT")
        and not origin_is_same_site()
    ):
        return jsonify(error="Request could not be accepted."), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: https://images.unsplash.com; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'; object-src 'none'"
    )
    return response


@app.errorhandler(404)
def not_found(_error):
    return jsonify(error="Not found."), 404


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify(error="Please send a valid form."), 413


@app.get("/")
@app.get("/index.html")
def index():
    return send_file(BASE_DIR / "index.html", mimetype="text/html")


@app.get("/assets/<path:asset_name>")
def topic_asset(asset_name: str):
    if asset_name not in TOPIC_PHOTO_ASSETS:
        return jsonify(error="Not found."), 404
    return send_file(BASE_DIR / "assets" / asset_name, mimetype="image/jpeg")


@app.get("/api/me")
def get_me():
    student = authenticated_student()
    if not student:
        return jsonify(error="You are not logged in."), 401
    return jsonify(user=public_student(student))


@app.get("/api/activities")
def get_activities():
    student = authenticated_student()
    if not student:
        return jsonify(error="Please log in to view your activities."), 401
    with connect_db() as db:
        rows = db.execute(
            """
            SELECT id,session_date,session_time,practicals,member_count,
                   session_cost,created_at
            FROM activities WHERE student_public_id=%s
            ORDER BY session_date DESC,id DESC
            """,
            (student["public_id"],),
        ).fetchall()
    return jsonify(activities=[dict(row) for row in rows])


@app.post("/api/register")
def register():
    data = request_json()
    if data is None:
        return jsonify(error="Please send a valid form."), 400

    name = str(data.get("name", "")).strip()
    school = str(data.get("school", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    phone_number = str(data.get("phone_number", "")).strip()
    password = data.get("password", "")
    year_value = data.get("exam_year")
    if not name or len(name) > 80:
        return jsonify(error="Enter a name up to 80 characters.", field="name"), 400
    if not school or len(school) > 120:
        return jsonify(error="Enter a school up to 120 characters.", field="school"), 400
    year = year_value if isinstance(year_value, int) and not isinstance(year_value, bool) else 0
    if year < 2027:
        return jsonify(error="Exam year must be 2027 or later.", field="exam_year"), 400
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return jsonify(error="Enter a valid email address.", field="email"), 400
    if not valid_phone_number(phone_number):
        return jsonify(
            error="Enter a valid phone number with 7 to 15 digits.",
            field="phone_number",
        ), 400
    if not isinstance(password, str) or not password_is_strong(password):
        return jsonify(
            error="Use 8+ characters with uppercase and lowercase letters, a number, and a symbol.",
            field="password",
        ), 400

    password_hash = hash_password(password)
    now = int(time.time())
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    try:
        with connect_db() as db:
            public_id = new_public_id(db)
            inserted = db.execute(
                """
                INSERT INTO students(
                    public_id,name,school,exam_year,email,phone_number,password_hash,created_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id
                """,
                (
                    public_id, name, school, year, email, phone_number,
                    password_hash, now,
                ),
            ).fetchone()
            student_id = inserted["id"]
            db.execute(
                "INSERT INTO sessions(token_hash,student_id,expires_at) VALUES(%s,%s,%s)",
                (token_hash, student_id, now + SESSION_SECONDS),
            )
            row = db.execute(
                """
                SELECT id,public_id,name,school,exam_year,email,phone_number
                FROM students WHERE id=%s
                """,
                (student_id,),
            ).fetchone()
    except UniqueViolation:
        return jsonify(
            error="An account already uses this email. Try logging in.",
            field="email",
        ), 409

    response = make_response(jsonify(user=public_student(row)), 201)
    set_session_cookie(response, token)
    return response


@app.post("/api/login")
def login():
    data = request_json()
    if data is None:
        return jsonify(error="Please send a valid form."), 400
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")
    if (
        not isinstance(password, str) or not password or len(password) > 128
        or not EMAIL_RE.fullmatch(email)
    ):
        return jsonify(error="Email or password is incorrect."), 401

    with connect_db() as db:
        row = db.execute("SELECT * FROM students WHERE email=%s", (email,)).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return jsonify(error="Email or password is incorrect."), 401

    now = int(time.time())
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    with connect_db() as db:
        db.execute(
            "INSERT INTO sessions(token_hash,student_id,expires_at) VALUES(%s,%s,%s)",
            (token_hash, row["id"], now + SESSION_SECONDS),
        )
    response = make_response(jsonify(user=public_student(row)), 200)
    set_session_cookie(response, token)
    return response


@app.post("/api/logout")
def logout():
    token = request.cookies.get(COOKIE_NAME)
    if token:
        token_hash = hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()
        with connect_db() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=%s", (token_hash,))
    response = make_response(jsonify(ok=True), 200)
    clear_session_cookie(response)
    return response


@app.put("/api/profile")
def update_profile():
    student = authenticated_student()
    if not student:
        return jsonify(error="Please log in to update your profile."), 401
    data = request_json()
    if data is None:
        return jsonify(error="Please send a valid form."), 400

    name = str(data.get("name", "")).strip()
    school = str(data.get("school", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    phone_number = str(data.get("phone_number", "")).strip()
    year_value = data.get("exam_year")
    year = year_value if isinstance(year_value, int) and not isinstance(year_value, bool) else 0
    if not name or len(name) > 80:
        return jsonify(error="Enter a name up to 80 characters.", field="name"), 400
    if not school or len(school) > 120:
        return jsonify(error="Enter a school up to 120 characters.", field="school"), 400
    if year < 2027:
        return jsonify(error="Exam year must be 2027 or later.", field="exam_year"), 400
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        return jsonify(error="Enter a valid email address.", field="email"), 400
    if not valid_phone_number(phone_number):
        return jsonify(
            error="Enter a valid phone number with 7 to 15 digits.",
            field="phone_number",
        ), 400

    try:
        with connect_db() as db:
            db.execute(
                """
                UPDATE students
                SET name=%s,school=%s,exam_year=%s,email=%s,phone_number=%s
                WHERE id=%s
                """,
                (name, school, year, email, phone_number, student["id"]),
            )
            row = db.execute(
                """
                SELECT id,public_id,name,school,exam_year,email,phone_number
                FROM students WHERE id=%s
                """,
                (student["id"],),
            ).fetchone()
    except UniqueViolation:
        return jsonify(
            error="Another account already uses this email.",
            field="email",
        ), 409
    return jsonify(user=public_student(row))


@app.post("/api/activities")
def create_activity():
    student = authenticated_student()
    if not student:
        return jsonify(error="Please log in before booking a practical session."), 401
    data = request_json()
    if data is None:
        return jsonify(error="Please send a valid form."), 400

    session_date = str(data.get("session_date", ""))
    session_time = str(data.get("session_time", ""))
    try:
        session_day = date.fromisoformat(session_date)
    except ValueError:
        return jsonify(error="Choose a valid session date."), 400
    if session_day < date.today():
        return jsonify(error="Choose today or a future date."), 400
    if session_time not in SESSION_TIMES:
        return jsonify(
            error="Choose an available time between 8:00 AM and 5:00 PM."
        ), 400

    practicals = data.get("practicals")
    if (
        not isinstance(practicals, list) or not practicals or len(practicals) > 39
        or any(not isinstance(item, str) or item not in ALLOWED_PRACTICALS for item in practicals)
        or len(set(practicals)) != len(practicals)
    ):
        return jsonify(error="Select at least one valid practical."), 400

    member_count = data.get("member_count")
    if (
        isinstance(member_count, bool) or not isinstance(member_count, int)
        or not 1 <= member_count <= 5
    ):
        return jsonify(error="Enter a participant count from 1 to 5."), 400

    session_cost = calculate_session_cost(practicals, member_count)
    try:
        with connect_db() as db:
            row = db.execute(
                """
                INSERT INTO activities(
                    student_id,student_public_id,session_date,session_time,
                    practicals,member_count,session_cost,created_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                RETURNING id,session_date,session_time,practicals,member_count,
                          session_cost,created_at
                """,
                (
                    student["id"], student["public_id"], session_date, session_time,
                    Jsonb(practicals), member_count, session_cost, int(time.time()),
                ),
            ).fetchone()
    except UniqueViolation:
        return jsonify(error="You already have a booking for this session."), 409
    return jsonify(activity=row), 201


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return jsonify(error="Request could not be accepted."), error.code
    app.logger.exception("Unhandled request error", exc_info=error)
    return jsonify(error="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    initialize_db()
    app.run(host=HOST, port=PORT, threaded=True)
