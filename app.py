"""Español para Todos — Flask backend.

Serves the PWA (public/) and a small JSON API for accounts and per-account
progress tracking. Auth uses signed bearer tokens (itsdangerous); passwords are
hashed with werkzeug. Data is stored in PostgreSQL.
"""

import os
import re
import sys
import time
import secrets
from datetime import datetime, date, timedelta

import psycopg2
from psycopg2.extras import RealDictCursor
from flask import Flask, request, jsonify, send_from_directory, g
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Run from the app's own directory. This keeps relative paths predictable and
# avoids os.getcwd() failing when the launcher's working directory is one the
# process isn't allowed to read (e.g. a macOS TCC-protected folder).
try:
    os.chdir(BASE_DIR)
except OSError:
    pass
# Allow `from src.curriculum ...` regardless of the process working directory.
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from src.curriculum import CURRICULUM, LESSON_IDS  # noqa: E402
PUBLIC_DIR = os.path.join(BASE_DIR, "public")

# PostgreSQL connection string. On Render this is provided automatically when a
# database is linked (render.yaml wires DATABASE_URL). Locally it defaults to a
# postgres on localhost.
DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/espanol"
)
# Some hosts hand out the legacy "postgres://" scheme; psycopg2 accepts both, but
# normalize for consistency.
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]

# Set SECRET_KEY in the environment for production so tokens survive restarts.
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
TOKEN_MAX_AGE = 60 * 60 * 24 * 30  # 30 days

app = Flask(__name__, static_folder=None)
serializer = URLSafeTimedSerializer(SECRET_KEY, salt="auth")

DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
def get_db():
    """One PostgreSQL connection per request, stored on Flask's `g`."""
    if "db" not in g:
        g.db = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        # Roll back anything left uncommitted on error, then close.
        if exc is not None:
            db.rollback()
        db.close()


def fetchone(sql, params=()):
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def fetchall(sql, params=()):
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def execute(sql, params=(), returning=False):
    with get_db().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone() if returning else None


def init_db():
    """Create tables if they don't exist, retrying while the DB comes up."""
    last_err = None
    for attempt in range(10):
        try:
            conn = psycopg2.connect(DATABASE_URL)
            with conn, conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id            SERIAL PRIMARY KEY,
                        username      TEXT UNIQUE NOT NULL,
                        email         TEXT,
                        password_hash TEXT NOT NULL,
                        learner_name  TEXT,
                        age_band      TEXT,
                        created_at    TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS lesson_progress (
                        id           SERIAL PRIMARY KEY,
                        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        lesson_id    TEXT NOT NULL,
                        score        INTEGER NOT NULL DEFAULT 0,
                        completed_at TEXT NOT NULL,
                        UNIQUE (user_id, lesson_id)
                    );
                    CREATE TABLE IF NOT EXISTS daily_activity (
                        id                SERIAL PRIMARY KEY,
                        user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        day               TEXT NOT NULL,
                        lessons_completed INTEGER NOT NULL DEFAULT 0,
                        minutes           INTEGER NOT NULL DEFAULT 0,
                        UNIQUE (user_id, day)
                    );
                    """
                )
            conn.close()
            return
        except psycopg2.OperationalError as e:  # DB not ready yet
            last_err = e
            time.sleep(min(2 ** attempt, 5))
    raise RuntimeError(f"Could not connect to PostgreSQL: {last_err}")


init_db()


# --------------------------------------------------------------------------- #
# Auth helpers
# --------------------------------------------------------------------------- #
def public_user(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "learnerName": row["learner_name"],
        "ageBand": row["age_band"],
        "createdAt": row["created_at"],
    }


def make_token(user_id):
    return serializer.dumps({"uid": user_id})


def current_user():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    try:
        data = serializer.loads(token, max_age=TOKEN_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    return fetchone("SELECT * FROM users WHERE id = %s", (data["uid"],))


def require_auth():
    user = current_user()
    if user is None:
        return None, (jsonify(error="Not authenticated"), 401)
    return user, None


# --------------------------------------------------------------------------- #
# API: auth
# --------------------------------------------------------------------------- #
@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify(error="Username and password are required"), 400
    if not (3 <= len(username) <= 30):
        return jsonify(error="Username must be 3–30 characters"), 400
    if len(password) < 6:
        return jsonify(error="Password must be at least 6 characters"), 400

    db = get_db()
    if fetchone("SELECT id FROM users WHERE username = %s", (username,)):
        return jsonify(error="That username is already taken"), 409

    row = execute(
        """INSERT INTO users (username, email, password_hash, learner_name, age_band, created_at)
           VALUES (%s, %s, %s, %s, %s, %s) RETURNING *""",
        (
            username,
            (data.get("email") or "").strip() or None,
            generate_password_hash(password, method="pbkdf2:sha256"),
            (data.get("learnerName") or "").strip() or None,
            (data.get("ageBand") or "").strip() or None,
            datetime.utcnow().isoformat(),
        ),
        returning=True,
    )
    db.commit()
    return jsonify(token=make_token(row["id"]), user=public_user(row))


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify(error="Username and password are required"), 400
    row = fetchone("SELECT * FROM users WHERE username = %s", (username,))
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify(error="Incorrect username or password"), 401
    return jsonify(token=make_token(row["id"]), user=public_user(row))


@app.get("/api/me")
def me():
    user, err = require_auth()
    if err:
        return err
    return jsonify(user=public_user(user))


@app.put("/api/me")
def update_me():
    user, err = require_auth()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    db = get_db()
    row = execute(
        "UPDATE users SET learner_name = %s, age_band = %s, email = %s WHERE id = %s RETURNING *",
        (
            (data.get("learnerName") or user["learner_name"]),
            (data.get("ageBand") or user["age_band"]),
            (data.get("email") or user["email"]),
            user["id"],
        ),
        returning=True,
    )
    db.commit()
    return jsonify(user=public_user(row))


# --------------------------------------------------------------------------- #
# API: curriculum (public)
# --------------------------------------------------------------------------- #
@app.get("/api/curriculum")
def curriculum():
    return jsonify(CURRICULUM)


# --------------------------------------------------------------------------- #
# API: progress
# --------------------------------------------------------------------------- #
def compute_streak(days):
    active = set(days)
    cursor = date.today()
    if cursor.isoformat() not in active:
        cursor = cursor - timedelta(days=1)
    streak = 0
    while cursor.isoformat() in active:
        streak += 1
        cursor = cursor - timedelta(days=1)
    return streak


@app.get("/api/progress")
def get_progress():
    user, err = require_auth()
    if err:
        return err
    rows = fetchall(
        "SELECT lesson_id, score, completed_at FROM lesson_progress WHERE user_id = %s",
        (user["id"],),
    )
    activity = fetchall(
        "SELECT day, lessons_completed, minutes FROM daily_activity WHERE user_id = %s ORDER BY day DESC",
        (user["id"],),
    )

    completed = {
        r["lesson_id"]: {"score": r["score"], "completedAt": r["completed_at"]} for r in rows
    }
    activity_list = [
        {"day": a["day"], "lessons_completed": a["lessons_completed"], "minutes": a["minutes"]}
        for a in activity
    ]
    return jsonify(
        completed=completed,
        completedCount=len(rows),
        totalLessons=len(LESSON_IDS),
        activity=activity_list,
        streak=compute_streak([a["day"] for a in activity]),
        totalMinutes=sum(a["minutes"] for a in activity),
    )


@app.post("/api/progress/complete")
def complete_lesson():
    user, err = require_auth()
    if err:
        return err
    data = request.get_json(silent=True) or {}
    lesson_id = data.get("lessonId")
    if lesson_id not in LESSON_IDS:
        return jsonify(error="Unknown lesson"), 400

    try:
        score = max(0, min(100, int(data.get("score") or 0)))
    except (TypeError, ValueError):
        score = 0
    try:
        minutes = max(0, min(600, int(data.get("minutes") or 0)))
    except (TypeError, ValueError):
        minutes = 0
    day = data.get("day")
    if not (isinstance(day, str) and DAY_RE.match(day)):
        day = date.today().isoformat()
    now = datetime.utcnow().isoformat()

    db = get_db()
    already = fetchone(
        "SELECT id FROM lesson_progress WHERE user_id = %s AND lesson_id = %s",
        (user["id"], lesson_id),
    )

    # Keep the best score; refresh the completion timestamp.
    execute(
        """INSERT INTO lesson_progress (user_id, lesson_id, score, completed_at)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (user_id, lesson_id)
           DO UPDATE SET score = GREATEST(lesson_progress.score, EXCLUDED.score),
                         completed_at = EXCLUDED.completed_at""",
        (user["id"], lesson_id, score, now),
    )
    # A lesson counts toward the day's tally only the first time it's finished,
    # but minutes always accrue.
    inc = 0 if already else 1
    execute(
        """INSERT INTO daily_activity (user_id, day, lessons_completed, minutes)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (user_id, day)
           DO UPDATE SET lessons_completed = daily_activity.lessons_completed + EXCLUDED.lessons_completed,
                         minutes = daily_activity.minutes + EXCLUDED.minutes""",
        (user["id"], day, inc, minutes),
    )
    db.commit()
    return jsonify(ok=True)


# --------------------------------------------------------------------------- #
# Static PWA
# --------------------------------------------------------------------------- #
@app.get("/service-worker.js")
def service_worker():
    resp = send_from_directory(PUBLIC_DIR, "service-worker.js")
    resp.headers["Cache-Control"] = "no-cache"  # never cache the SW itself
    return resp


@app.get("/")
def index():
    return send_from_directory(PUBLIC_DIR, "index.html")


@app.get("/<path:path>")
def static_or_spa(path):
    full = os.path.join(PUBLIC_DIR, path)
    if os.path.isfile(full):
        return send_from_directory(PUBLIC_DIR, path)
    # SPA fallback for client routes
    return send_from_directory(PUBLIC_DIR, "index.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    app.run(host="0.0.0.0", port=port, debug=True)
