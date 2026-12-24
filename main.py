import asyncio
import csv
import hashlib
import hmac
import html as html_lib
import io
import os
import re
import secrets
import sqlite3
import string
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from authlib.integrations.starlette_client import OAuth
from dotenv import load_dotenv
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from starlette.middleware.sessions import SessionMiddleware

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None
    dict_row = None

WIB = timezone(timedelta(hours=7))


def now_wib_str() -> str:
    return datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S")


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY", "gdgoc-pens-verifier-secret-2026")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin")
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_OAUTH_ENABLED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

# Cloudflare Turnstile Keys
TURNSTILE_SITE_KEY = os.getenv("TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY", "").strip()

RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if RAW_DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + RAW_DATABASE_URL[len("postgres://") :]
else:
    DATABASE_URL = RAW_DATABASE_URL

USE_POSTGRES = bool(DATABASE_URL)
SQLITE_PATH = Path("/tmp/verifier.db") if os.getenv("VERCEL") else (BASE_DIR / "verifier.db")
PH = "%s" if USE_POSTGRES else "?"

VALID_CHECK_TYPES = (
    "http_200",
    "env_git_exposed",
    "app_debug",
    "allowed_origin",
    "status_token_boot",
    "cloudflare_edge",
)
VALID_DIFFICULTIES = ("Beginner", "Intermediate", "Advanced")
RATE_LIMIT_SECONDS = 300

CHECK_TYPE_LABELS = {
    "http_200": "Web Dapat Diakses",
    "env_git_exposed": "File Internal Tidak Terekspos",
    "app_debug": "Production Mode Aktif",
    "allowed_origin": "Web Hanya Bisa Diakses Dari Alamat Tertentu",
    "status_token_boot": "Token Valid",
    "cloudflare_edge": "Menggunakan Cloudflare Tunnel",
}

LEGACY_CHECK_TYPE_MAP = {
    "http_200": "http_200",
    "cf_header": "cloudflare_edge",
    "challenge_code": "status_token_boot",
    "manual_confirm": "http_200",
    "url_contains": "http_200",
}

_db_initialized = False
_user_has_username_col = False
_user_has_full_name_col = False


async def verify_turnstile(token: str) -> bool:
    if not TURNSTILE_SECRET_KEY:
        return True  # bypass otomatis kalau secret key belum diset di lokal
    if not token:
        return False
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={
                    "secret": TURNSTILE_SECRET_KEY,
                    "response": token,
                },
            )
            return bool(resp.json().get("success", False))
    except httpx.HTTPError:
        return False


oauth = OAuth()
if GOOGLE_OAUTH_ENABLED:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt, expected_hex = stored_hash.split("$", 1)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(digest.hex(), expected_hex)


@contextmanager
def get_conn():
    if USE_POSTGRES:
        if psycopg is None:
            raise RuntimeError("psycopg is required when DATABASE_URL is configured.")
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)
        try:
            yield conn
        finally:
            conn.close()
    else:
        conn = sqlite3.connect(str(SQLITE_PATH), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
        finally:
            conn.close()


class _sqlite_cursor:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.cur = None

    def __enter__(self):
        self.cur = self.conn.cursor()
        return self.cur

    def __exit__(self, exc_type, exc, tb):
        if self.cur is not None:
            self.cur.close()


def get_cursor(conn):
    return conn.cursor() if USE_POSTGRES else _sqlite_cursor(conn)


def row_to_dict(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    return dict(row)


def rows_to_dicts(rows: list[Any]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows if r is not None]


def _get_table_columns(cur, table_name: str) -> set[str]:
    if USE_POSTGRES:
        cur.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = %s
            """,
            (table_name,),
        )
        return {r["column_name"] for r in cur.fetchall()}
    cur.execute(f"PRAGMA table_info({table_name})")
    return {r["name"] for r in cur.fetchall()}


def _generate_code_value() -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "GDG-" + "".join(secrets.choice(alphabet) for _ in range(4))


def generate_unique_challenge_code(cur) -> str:
    for _ in range(120):
        candidate = _generate_code_value()
        cur.execute(f"SELECT id FROM users WHERE challenge_code = {PH}", (candidate,))
        if cur.fetchone() is None:
            return candidate
    raise RuntimeError("Unable to generate unique challenge code.")


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or f"lab-{secrets.token_hex(3)}"


def generate_unique_slug(cur, title: str) -> str:
    base = slugify(title)
    candidate = base
    idx = 2
    while True:
        cur.execute(f"SELECT id FROM labs WHERE slug = {PH}", (candidate,))
        if cur.fetchone() is None:
            return candidate
        candidate = f"{base}-{idx}"
        idx += 1


def _generate_unique_username(cur, email: str, exclude_user_id: int | None = None) -> str:
    base = (re.sub(r"[^a-zA-Z0-9_.-]+", "", (email or "").split("@")[0]) or "user")[:24]
    candidate = base
    counter = 1
    while True:
        if exclude_user_id is None:
            cur.execute(f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH})", (candidate,))
        else:
            cur.execute(
                f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH}) AND id <> {PH}",
                (candidate, exclude_user_id),
            )
        if cur.fetchone() is None:
            return candidate
        counter += 1
        candidate = f"{base}{counter}"


def _insert_user(
    cur,
    *,
    name: str,
    email: str,
    password_hash: str | None,
    google_id: str | None,
    challenge_code: str,
    is_admin: bool,
) -> int:
    cols = ["name", "email", "password_hash", "google_id", "challenge_code", "deployed_url", "is_admin"]
    vals: list[Any] = [
        name,
        email,
        password_hash,
        google_id,
        challenge_code,
        "",
        is_admin if USE_POSTGRES else int(is_admin),
    ]

    if _user_has_username_col:
        cols.append("username")
        vals.append(_generate_unique_username(cur, email))

    if _user_has_full_name_col:
        cols.append("full_name")
        vals.append(name)

    col_sql = ", ".join(cols)
    ph_sql = ", ".join([PH] * len(cols))

    if USE_POSTGRES:
        cur.execute(f"INSERT INTO users ({col_sql}) VALUES ({ph_sql}) RETURNING id", tuple(vals))
        return int(cur.fetchone()["id"])
    cur.execute(f"INSERT INTO users ({col_sql}) VALUES ({ph_sql})", tuple(vals))
    return int(cur.lastrowid)


DEFAULT_LAB_SLUG = "study-jam-1-build-and-ship"
DEFAULT_LAB_CHECKS = [
    (
        1,
        "Web Normal",
        "Halaman web bisa diakses publik dan tampil dengan normal.",
        "http_200",
        "",
        1,
    ),
    (
        2,
        "Keamanan Dasar",
        "Berkas internal dan riwayat proyek tidak terbuka untuk publik.",
        "env_git_exposed",
        "",
        1,
    ),
    (
        3,
        "Mode Produksi",
        "Aplikasi berjalan dalam mode produksi tanpa membocorkan detail error internal.",
        "app_debug",
        "/api/transactions/999999999",
        1,
    ),
    (
        4,
        "Kontrol Akses",
        "Hanya alamat yang diizinkan yang dapat mengakses layanan aplikasi.",
        "allowed_origin",
        "/api/status",
        1,
    ),
    (
        5,
        "Identitas Aplikasi",
        "Aplikasi menampilkan identitas unik milikmu. Pastikan kode ini tidak dipakai bersama peserta lain.",
        "status_token_boot",
        "/api/status",
        1,
    ),
    (
        6,
        "Cloudflare Tunnel",
        "Akses web berjalan melalui jaringan perlindungan Cloudflare.",
        "cloudflare_edge",
        "",
        1,
    ),
]

LEGACY_DEFAULT_TITLE_MAP = {
    "Link Responds": ("Web Normal", "Halaman web bisa diakses publik dan tampil dengan normal."),
    "No .env / .git Leak": ("Keamanan Dasar", "Berkas internal dan riwayat proyek tidak terbuka untuk publik."),
    "App Debug Off": ("Mode Produksi", "Aplikasi berjalan dalam mode produksi tanpa membocorkan detail error internal."),
    "Allowed Origin": ("Kontrol Akses", "Hanya alamat yang diizinkan yang dapat mengakses layanan aplikasi."),
    "Token & Boot ID": ("Identitas Aplikasi", "Aplikasi menampilkan identitas unik milikmu. Pastikan kode ini tidak dipakai bersama peserta lain."),
    "Cloudflare Edge": ("Cloudflare Tunnel", "Akses web berjalan melalui jaringan perlindungan Cloudflare."),
}


def _seed_default_lab(cur) -> None:
    cur.execute(f"SELECT id FROM labs WHERE slug = {PH}", (DEFAULT_LAB_SLUG,))
    existing = cur.fetchone()
    if existing is not None:
        lab_id = int(existing["id"])
    else:
        pub_val: Any = True if USE_POSTGRES else 1
        title = "Study Jam #1: Build & Ship Your First Web App"
        description = (
            "Bangun web app pertamamu, publikasikan ke internet menggunakan Cloudflare Tunnel di eepiswlan.ai.id, "
            "lalu verifikasi semua kategori secara otomatis dan bertahap."
        )
        if USE_POSTGRES:
            cur.execute(
                """
                INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (DEFAULT_LAB_SLUG, title, description, "Beginner", 60, pub_val),
            )
            lab_id = int(cur.fetchone()["id"])
        else:
            cur.execute(
                """
                INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (DEFAULT_LAB_SLUG, title, description, "Beginner", 60, pub_val),
            )
            lab_id = int(cur.lastrowid)

    cur.execute(
        f"SELECT id, title FROM lab_checks WHERE lab_id = {PH}",
        (lab_id,),
    )
    existing_checks = rows_to_dicts(cur.fetchall())
    if existing_checks:
        for row in existing_checks:
            mapped = LEGACY_DEFAULT_TITLE_MAP.get(row["title"])
            if mapped is not None:
                cur.execute(
                    f"UPDATE lab_checks SET title = {PH}, description = {PH} WHERE id = {PH}",
                    (mapped[0], mapped[1], int(row["id"])),
                )
        return

    for order, check_title, description, check_type, check_target, points in DEFAULT_LAB_CHECKS:
        cur.execute(
            f"""
            INSERT INTO lab_checks (lab_id, check_order, title, description, check_type, check_target, points)
            VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
            """,
            (lab_id, order, check_title, description, check_type, check_target, points),
        )


def _migrate_legacy_lab_checks(cur) -> None:
    """Copy old per-step lab definitions into lab_checks for non-default labs."""
    cur.execute(f"SELECT id FROM labs WHERE slug = {PH}", (DEFAULT_LAB_SLUG,))
    default_row = cur.fetchone()
    default_lab_id = int(default_row["id"]) if default_row else None

    cur.execute("SELECT id FROM labs ORDER BY id ASC")
    for lab_row in cur.fetchall():
        lab_id = int(lab_row["id"])
        if default_lab_id is not None and lab_id == default_lab_id:
            continue
        cur.execute(f"SELECT id FROM lab_checks WHERE lab_id = {PH} LIMIT 1", (lab_id,))
        if cur.fetchone() is not None:
            continue
        cur.execute(
            f"""
            SELECT step_order, title, instructions, check_type, check_target
            FROM lab_steps
            WHERE lab_id = {PH}
            ORDER BY step_order ASC, id ASC
            """,
            (lab_id,),
        )
        legacy_steps = rows_to_dicts(cur.fetchall())
        for idx, step in enumerate(legacy_steps, start=1):
            mapped = LEGACY_CHECK_TYPE_MAP.get(step["check_type"], "http_200")
            cur.execute(
                f"""
                INSERT INTO lab_checks (lab_id, check_order, title, description, check_type, check_target, points)
                VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                """,
                (
                    lab_id,
                    int(step["step_order"] or idx),
                    step["title"],
                    step["instructions"] or "",
                    mapped,
                    step["check_target"] or "",
                    1,
                ),
            )


def init_db() -> None:
    global _db_initialized, _user_has_username_col, _user_has_full_name_col

    if USE_POSTGRES:
        create_users = """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                google_id TEXT,
                challenge_code TEXT UNIQUE NOT NULL,
                deployed_url TEXT NOT NULL DEFAULT '',
                is_admin BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_labs = """
            CREATE TABLE IF NOT EXISTS labs (
                id SERIAL PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                difficulty TEXT NOT NULL DEFAULT 'Beginner',
                duration_minutes INTEGER NOT NULL DEFAULT 45,
                is_published BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_steps = """
            CREATE TABLE IF NOT EXISTS lab_steps (
                id SERIAL PRIMARY KEY,
                lab_id INTEGER NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
                step_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                instructions TEXT NOT NULL DEFAULT '',
                check_type TEXT NOT NULL DEFAULT 'manual_confirm',
                check_target TEXT NOT NULL DEFAULT '',
                points INTEGER NOT NULL DEFAULT 10
            )
        """
        create_progress = """
            CREATE TABLE IF NOT EXISTS step_progress (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                lab_id INTEGER NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
                step_id INTEGER NOT NULL REFERENCES lab_steps(id) ON DELETE CASCADE,
                status TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, step_id)
            )
        """
        create_submissions = """
            CREATE TABLE IF NOT EXISTS submissions (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                lab_id INTEGER REFERENCES labs(id) ON DELETE SET NULL,
                step_id INTEGER REFERENCES lab_steps(id) ON DELETE SET NULL,
                deployed_url TEXT NOT NULL,
                github_url TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                http_status INTEGER,
                cloudflare_detected BOOLEAN NOT NULL DEFAULT FALSE,
                challenge_matched BOOLEAN NOT NULL DEFAULT FALSE,
                notes TEXT NOT NULL DEFAULT '',
                checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_checks = """
            CREATE TABLE IF NOT EXISTS lab_checks (
                id SERIAL PRIMARY KEY,
                lab_id INTEGER NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
                check_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                check_type TEXT NOT NULL DEFAULT 'http_200',
                check_target TEXT NOT NULL DEFAULT '',
                points INTEGER NOT NULL DEFAULT 1
            )
        """
        create_verifications = """
            CREATE TABLE IF NOT EXISTS verifications (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                lab_id INTEGER REFERENCES labs(id) ON DELETE SET NULL,
                deployed_url TEXT NOT NULL,
                passed_count INTEGER NOT NULL DEFAULT 0,
                total_checks INTEGER NOT NULL DEFAULT 0,
                score INTEGER NOT NULL DEFAULT 0,
                total_points INTEGER NOT NULL DEFAULT 0,
                boot_id TEXT,
                token_matched BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_verification_results = """
            CREATE TABLE IF NOT EXISTS verification_results (
                id SERIAL PRIMARY KEY,
                verification_id INTEGER NOT NULL REFERENCES verifications(id) ON DELETE CASCADE,
                check_id INTEGER,
                check_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                check_type TEXT NOT NULL,
                passed BOOLEAN NOT NULL DEFAULT FALSE,
                points INTEGER NOT NULL DEFAULT 1,
                http_status INTEGER,
                message TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_device_boots = """
            CREATE TABLE IF NOT EXISTS device_boots (
                boot_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
    else:
        create_users = """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL DEFAULT '',
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                google_id TEXT,
                challenge_code TEXT UNIQUE NOT NULL,
                deployed_url TEXT NOT NULL DEFAULT '',
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_labs = """
            CREATE TABLE IF NOT EXISTS labs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                difficulty TEXT NOT NULL DEFAULT 'Beginner',
                duration_minutes INTEGER NOT NULL DEFAULT 45,
                is_published INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_steps = """
            CREATE TABLE IF NOT EXISTS lab_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                step_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                instructions TEXT NOT NULL DEFAULT '',
                check_type TEXT NOT NULL DEFAULT 'manual_confirm',
                check_target TEXT NOT NULL DEFAULT '',
                points INTEGER NOT NULL DEFAULT 10,
                FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE
            )
        """
        create_progress = """
            CREATE TABLE IF NOT EXISTS step_progress (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lab_id INTEGER NOT NULL,
                step_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, step_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE,
                FOREIGN KEY (step_id) REFERENCES lab_steps(id) ON DELETE CASCADE
            )
        """
        create_submissions = """
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lab_id INTEGER,
                step_id INTEGER,
                deployed_url TEXT NOT NULL,
                github_url TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                http_status INTEGER,
                cloudflare_detected INTEGER NOT NULL DEFAULT 0,
                challenge_matched INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """
        create_checks = """
            CREATE TABLE IF NOT EXISTS lab_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                lab_id INTEGER NOT NULL,
                check_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                check_type TEXT NOT NULL DEFAULT 'http_200',
                check_target TEXT NOT NULL DEFAULT '',
                points INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (lab_id) REFERENCES labs(id) ON DELETE CASCADE
            )
        """
        create_verifications = """
            CREATE TABLE IF NOT EXISTS verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lab_id INTEGER,
                deployed_url TEXT NOT NULL,
                passed_count INTEGER NOT NULL DEFAULT 0,
                total_checks INTEGER NOT NULL DEFAULT 0,
                score INTEGER NOT NULL DEFAULT 0,
                total_points INTEGER NOT NULL DEFAULT 0,
                boot_id TEXT,
                token_matched INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """
        create_verification_results = """
            CREATE TABLE IF NOT EXISTS verification_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                verification_id INTEGER NOT NULL,
                check_id INTEGER,
                check_order INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                check_type TEXT NOT NULL,
                passed INTEGER NOT NULL DEFAULT 0,
                points INTEGER NOT NULL DEFAULT 1,
                http_status INTEGER,
                message TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (verification_id) REFERENCES verifications(id) ON DELETE CASCADE
            )
        """
        create_device_boots = """
            CREATE TABLE IF NOT EXISTS device_boots (
                boot_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(create_users)
            cur.execute(create_labs)
            cur.execute(create_steps)
            cur.execute(create_progress)
            cur.execute(create_submissions)
            cur.execute(create_checks)
            cur.execute(create_verifications)
            cur.execute(create_verification_results)
            cur.execute(create_device_boots)

            user_cols = _get_table_columns(cur, "users")
            _user_has_full_name_col = "full_name" in user_cols

            if "username" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN username TEXT")
                user_cols.add("username")
            _user_has_username_col = True

            if "name" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT ''")
                if _user_has_full_name_col and _user_has_username_col:
                    cur.execute(
                        "UPDATE users SET name = COALESCE(NULLIF(full_name, ''), NULLIF(username, ''), email) WHERE name = ''"
                    )
                elif _user_has_username_col:
                    cur.execute("UPDATE users SET name = COALESCE(NULLIF(username, ''), email) WHERE name = ''")
                else:
                    cur.execute("UPDATE users SET name = email WHERE name = ''")
            if "google_id" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN google_id TEXT")
            if "deployed_url" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN deployed_url TEXT NOT NULL DEFAULT ''")
            if USE_POSTGRES:
                cur.execute("ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL")

            cur.execute("SELECT id, email, username FROM users ORDER BY id ASC")
            for existing_user in rows_to_dicts(cur.fetchall()):
                if (existing_user.get("username") or "").strip():
                    continue
                candidate = _generate_unique_username(cur, existing_user.get("email") or "")
                cur.execute(
                    f"UPDATE users SET username = {PH} WHERE id = {PH}",
                    (candidate, int(existing_user["id"])),
                )

            sub_cols = _get_table_columns(cur, "submissions")
            if "lab_id" not in sub_cols:
                if USE_POSTGRES:
                    cur.execute("ALTER TABLE submissions ADD COLUMN lab_id INTEGER REFERENCES labs(id) ON DELETE SET NULL")
                else:
                    cur.execute("ALTER TABLE submissions ADD COLUMN lab_id INTEGER")
            if "step_id" not in sub_cols:
                if USE_POSTGRES:
                    cur.execute(
                        "ALTER TABLE submissions ADD COLUMN step_id INTEGER REFERENCES lab_steps(id) ON DELETE SET NULL"
                    )
                else:
                    cur.execute("ALTER TABLE submissions ADD COLUMN step_id INTEGER")

            admin_email = ADMIN_USERNAME.lower()
            if _user_has_username_col:
                cur.execute(
                    f"SELECT id FROM users WHERE LOWER(email) = LOWER({PH}) OR LOWER(username) = LOWER({PH})",
                    (admin_email, ADMIN_USERNAME),
                )
            else:
                cur.execute(f"SELECT id FROM users WHERE LOWER(email) = LOWER({PH})", (admin_email,))
            if cur.fetchone() is None:
                admin_code = "GDG-ADMN"
                cur.execute(f"SELECT id FROM users WHERE challenge_code = {PH}", (admin_code,))
                if cur.fetchone() is not None:
                    admin_code = generate_unique_challenge_code(cur)
                _insert_user(
                    cur,
                    name="Administrator",
                    email=admin_email,
                    password_hash=hash_password(ADMIN_PASSWORD),
                    google_id=None,
                    challenge_code=admin_code,
                    is_admin=True,
                )

            _seed_default_lab(cur)
            _migrate_legacy_lab_checks(cur)
        conn.commit()
    _db_initialized = True


def ensure_db_initialized() -> None:
    if not _db_initialized:
        init_db()


def get_current_user(request: Request) -> dict[str, Any] | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    ensure_db_initialized()
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, name, username, email, password_hash, google_id, challenge_code, deployed_url,
                       is_admin, created_at
                FROM users
                WHERE id = {PH}
                """,
                (user_id,),
            )
            user = row_to_dict(cur.fetchone())
            if user:
                user["is_admin"] = bool(user["is_admin"])
                user["name"] = user["name"] or user["email"].split("@")[0]
                user["username"] = user.get("username") or user["email"].split("@")[0]
                user["has_password"] = bool(user.get("password_hash"))
                user.pop("password_hash", None)
            return user


def pop_flash(request: Request) -> dict[str, str] | None:
    return request.session.pop("flash", None)


def set_flash(request: Request, kind: str, message: str) -> None:
    request.session["flash"] = {"kind": kind, "message": message}


def safe_next_url(raw_next: str, fallback: str = "/dashboard") -> str:
    candidate = (raw_next or "").strip()
    if candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return fallback


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Please enter a valid http:// or https:// URL.")
    return url


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def format_timestamp(value: Any) -> str:
    if value is None:
        return "-"
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def _format_inline_md(escaped: str) -> str:
    escaped = re.sub(
        r"`([^`]+)`",
        r'<code class="rounded-md border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[12px] font-medium text-emerald-800">\1</code>',
        escaped,
    )
    escaped = re.sub(r"\*\*([^*]+)\*\*", r'<strong class="font-bold text-slate-900">\1</strong>', escaped)
    escaped = re.sub(
        r"(https?://[^\s<)]+)",
        r'<a href="\1" target="_blank" rel="noopener noreferrer" class="font-semibold text-emerald-700 underline decoration-emerald-300 underline-offset-2 hover:text-emerald-800">\1</a>',
        escaped,
    )
    return escaped


def render_md_filter(value: str | None) -> Markup:
    if not value:
        return Markup("")
    text = value.replace("\r\n", "\n")
    blocks = re.split(r"(```[\s\S]*?```)", text)
    html_parts: list[str] = []

    for block in blocks:
        if not block:
            continue
        if block.startswith("```") and block.endswith("```"):
            inner = block[3:-3].strip("\n")
            lines = inner.split("\n", 1)
            if len(lines) == 2 and re.match(r"^[a-zA-Z0-9_+-]+$", lines[0].strip()):
                code_body = lines[1]
            else:
                code_body = inner
            esc_code = html_lib.escape(code_body)
            html_parts.append(
                '<div class="group relative my-4 overflow-hidden rounded-2xl border border-slate-200 bg-slate-900">'
                '<button type="button" onclick="copyCodeBlock(this)" '
                'class="absolute right-2.5 top-2.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-200 transition hover:border-emerald-400 hover:text-emerald-300">'
                "Copy</button>"
                f'<pre class="overflow-x-auto p-4 pr-16 font-mono text-xs leading-relaxed text-emerald-300"><code>{esc_code}</code></pre>'
                "</div>"
            )
            continue

        lines = block.split("\n")
        in_ul = False
        in_ol = False
        para_lines: list[str] = []

        def flush_para():
            if para_lines:
                content = "<br/>".join(_format_inline_md(html_lib.escape(l)) for l in para_lines)
                html_parts.append(f'<p class="my-2.5 text-sm leading-relaxed text-slate-700">{content}</p>')
                para_lines.clear()

        def close_lists():
            nonlocal in_ul, in_ol
            if in_ul:
                html_parts.append("</ul>")
                in_ul = False
            if in_ol:
                html_parts.append("</ol>")
                in_ol = False

        for line in lines:
            stripped = line.strip()
            if not stripped:
                flush_para()
                close_lists()
                continue
            ul_match = re.match(r"^[-*]\s+(.+)$", stripped)
            ol_match = re.match(r"^\d+\.\s+(.+)$", stripped)
            if ul_match:
                flush_para()
                if in_ol:
                    html_parts.append("</ol>")
                    in_ol = False
                if not in_ul:
                    html_parts.append('<ul class="my-2.5 list-disc space-y-1.5 pl-5 text-sm text-slate-700">')
                    in_ul = True
                html_parts.append(f"<li>{_format_inline_md(html_lib.escape(ul_match.group(1)))}</li>")
            elif ol_match:
                flush_para()
                if in_ul:
                    html_parts.append("</ul>")
                    in_ul = False
                if not in_ol:
                    html_parts.append('<ol class="my-2.5 list-decimal space-y-1.5 pl-5 text-sm text-slate-700">')
                    in_ol = True
                html_parts.append(f"<li>{_format_inline_md(html_lib.escape(ol_match.group(1)))}</li>")
            else:
                close_lists()
                para_lines.append(stripped)

        flush_para()
        close_lists()

    return Markup("\n".join(html_parts))


def _now_wib_naive() -> datetime:
    return datetime.now(WIB).replace(tzinfo=None)


def _parse_db_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    text = str(value).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except ValueError:
        return None


def _format_retry_after(seconds: int) -> str:
    minutes, secs = divmod(max(0, int(seconds)), 60)
    return f"{minutes} menit {secs} detik" if minutes else f"{secs} detik"


def _join_check_url(deployed_url: str, path: str, default_path: str) -> str:
    raw = (path or "").strip() or default_path
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    if raw.startswith("/"):
        return urljoin(deployed_url, raw)
    return urljoin(deployed_url, "/" + raw)


ENV_LEAK_RE = re.compile(r"(?im)^\s*(APP_KEY|APP_ENV|APP_DEBUG|DB_CONNECTION|DB_PASSWORD|APP_NAME)\s*=")
GIT_CONFIG_RE = re.compile(r"(\[core\]|repositoryformatversion|\[remote\s)", re.I)
GIT_HEAD_RE = re.compile(r"^(ref:\s*refs/|[\da-f]{40}\s*$)", re.I)


async def _check_http_200(client, deployed_url: str, check_target: str) -> dict[str, Any]:
    target = (check_target or "").strip()
    url_to_check = urljoin(deployed_url, target) if target.startswith("/") else deployed_url
    resp = await client.get(url_to_check)
    status = resp.status_code
    passed = status == 200
    message = (
        f"HTTP 200 OK dari {url_to_check}."
        if passed
        else f"Expected HTTP 200 OK, dapat HTTP {status} dari {url_to_check}."
    )
    return {"passed": passed, "http_status": status, "message": message, "meta": {}}


async def _check_env_git_exposed(client, deployed_url: str, check_target: str) -> dict[str, Any]:
    probes = [
        ("/backend/.env", ENV_LEAK_RE),
        ("/.git/config", GIT_CONFIG_RE),
        ("/.git/HEAD", GIT_HEAD_RE),
    ]
    exposed: list[str] = []
    first_status: int | None = None
    for path, marker_re in probes:
        resp = await client.get(urljoin(deployed_url, path))
        if first_status is None:
            first_status = resp.status_code
        if resp.status_code == 200 and marker_re.search(resp.text or ""):
            exposed.append(f"{path} (HTTP {resp.status_code})")
    if exposed:
        return {
            "passed": False,
            "http_status": first_status,
            "message": "File sensitif bocor dan bisa diakses publik: " + ", ".join(exposed) + ".",
            "meta": {},
        }
    return {
        "passed": True,
        "http_status": first_status,
        "message": "Aman: /backend/.env dan /.git tidak dapat diakses publik.",
        "meta": {},
    }


async def _check_app_debug(client, deployed_url: str, check_target: str) -> dict[str, Any]:
    url = _join_check_url(deployed_url, check_target, "/api/transactions/999999999")
    resp = await client.get(url, headers={"Accept": "application/json"})
    status = resp.status_code
    body = resp.text or ""
    lower_body = body.lower()
    debug_markers = ("whoops", "ignition", "stack trace", "vendor/laravel/framework")
    debug_leaked = any(marker in lower_body for marker in debug_markers)
    if not debug_leaked:
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict) and any(key in payload for key in ("exception", "trace", "file", "line")):
            debug_leaked = True
    if debug_leaked:
        return {
            "passed": False,
            "http_status": status,
            "message": "APP_DEBUG=true terdeteksi: response error membocorkan detail internal (stack trace/exception).",
            "meta": {},
        }
    return {
        "passed": True,
        "http_status": status,
        "message": "APP_DEBUG tidak aktif: error tidak membocorkan stack trace.",
        "meta": {},
    }


async def _check_allowed_origin(client, deployed_url: str, check_target: str) -> dict[str, Any]:
    url = _join_check_url(deployed_url, check_target, "/api/status")
    parsed = urlparse(deployed_url)
    own_origin = f"{parsed.scheme}://{parsed.netloc}"
    evil_origin = "https://evil-origin.example"
    evil_resp = await client.get(url, headers={"Origin": evil_origin, "Accept": "application/json"})
    own_resp = await client.get(url, headers={"Origin": own_origin, "Accept": "application/json"})
    evil_acao = (evil_resp.headers.get("access-control-allow-origin") or "").strip()
    own_acao = (own_resp.headers.get("access-control-allow-origin") or "").strip()
    problems: list[str] = []
    if evil_acao == "*" or own_acao == "*":
        problems.append("Access-Control-Allow-Origin bernilai `*` (semua origin diizinkan).")
    if evil_acao == evil_origin:
        problems.append(f"Origin asing {evil_origin} direfleksikan/diizinkan.")
    if own_acao and own_acao not in ("*", own_origin):
        problems.append(f"Origin yang diizinkan tidak sesuai domain sendiri: {own_acao}.")
    if evil_acao and evil_acao not in ("*", evil_origin) and evil_acao != own_origin:
        problems.append(f"Origin asing diizinkan: {evil_acao}.")
    if problems:
        return {
            "passed": False,
            "http_status": evil_resp.status_code,
            "message": " ".join(problems),
            "meta": {},
        }
    return {
        "passed": True,
        "http_status": evil_resp.status_code,
        "message": "CORS aman: origin asing ditolak dan wildcard tidak dipakai.",
        "meta": {},
    }


async def _check_status_token_boot(
    client,
    deployed_url: str,
    check_target: str,
    challenge_code: str,
) -> dict[str, Any]:
    path = (check_target or "").strip() or "/api/status"
    url = _join_check_url(deployed_url, path, "/api/status")
    resp = await client.get(url, headers={"Accept": "application/json"})
    status = resp.status_code
    if status != 200:
        return {
            "passed": False,
            "http_status": status,
            "message": f"Endpoint {path} mengembalikan HTTP {status} (harus 200 JSON).",
            "meta": {"token_matched": False, "boot_id": ""},
        }
    try:
        payload = resp.json()
    except ValueError:
        return {
            "passed": False,
            "http_status": status,
            "message": f"Response {path} bukan JSON yang valid.",
            "meta": {"token_matched": False, "boot_id": ""},
        }
    if not isinstance(payload, dict):
        return {
            "passed": False,
            "http_status": status,
            "message": f"Response {path} tidak berformat objek JSON.",
            "meta": {"token_matched": False, "boot_id": ""},
        }
    token = str(payload.get("token") or "").strip()
    boot_id = str(payload.get("boot_id") or "").strip()
    token_matched = bool(token) and token.upper() == (challenge_code or "").strip().upper()
    meta = {"token_matched": token_matched, "boot_id": boot_id}
    if not token_matched:
        return {
            "passed": False,
            "http_status": status,
            "message": (
                f"token di {path} tidak cocok dengan challenge code kamu ({challenge_code}). "
                f"Set VERIFIER_TOKEN={challenge_code} di backend/.env."
            ),
            "meta": meta,
        }
    if not boot_id:
        return {
            "passed": False,
            "http_status": status,
            "message": f"boot_id tidak ditemukan di response {path}.",
            "meta": meta,
        }
    return {
        "passed": True,
        "http_status": status,
        "message": "token cocok dan boot_id tersedia.",
        "meta": meta,
    }


async def _check_cloudflare_edge(client, deployed_url: str, check_target: str) -> dict[str, Any]:
    target = (check_target or "").strip()
    url_to_check = urljoin(deployed_url, target) if target.startswith("/") else deployed_url
    resp = await client.get(url_to_check)
    status = resp.status_code
    cf_ray = (resp.headers.get("cf-ray") or "").strip()
    server_hdr = (resp.headers.get("server") or "").strip()
    if cf_ray:
        passed = True
        message = f"Cloudflare Edge verified (cf-ray: {cf_ray})."
    elif "cloudflare" in server_hdr.lower():
        passed = True
        message = f"Cloudflare Edge verified (server: {server_hdr})."
    else:
        passed = False
        message = f"Header Cloudflare tidak ditemukan (server: {server_hdr or 'none'}, tidak ada cf-ray)."
    return {"passed": passed, "http_status": status, "message": message, "meta": {}}


async def _run_single_check(
    client,
    *,
    deployed_url: str,
    challenge_code: str,
    check: dict[str, Any],
) -> dict[str, Any]:
    ctype = (check.get("check_type") or "").strip()
    target = check.get("check_target") or ""
    try:
        if ctype == "http_200":
            return await _check_http_200(client, deployed_url, target)
        if ctype == "env_git_exposed":
            return await _check_env_git_exposed(client, deployed_url, target)
        if ctype == "app_debug":
            return await _check_app_debug(client, deployed_url, target)
        if ctype == "allowed_origin":
            return await _check_allowed_origin(client, deployed_url, target)
        if ctype == "status_token_boot":
            return await _check_status_token_boot(client, deployed_url, target, challenge_code)
        if ctype == "cloudflare_edge":
            return await _check_cloudflare_edge(client, deployed_url, target)
    except httpx.TimeoutException:
        return {
            "passed": False,
            "http_status": None,
            "message": f"Request ke {deployed_url} timeout setelah 8 detik.",
            "meta": {},
        }
    except httpx.HTTPError as exc:
        return {
            "passed": False,
            "http_status": None,
            "message": f"Gagal menghubungi {deployed_url}: {exc}",
            "meta": {},
        }
    return {
        "passed": False,
        "http_status": None,
        "message": f"Tipe verifikasi tidak dikenal: {ctype}",
        "meta": {},
    }


async def run_all_checks(
    *,
    deployed_url: str,
    challenge_code: str,
    checks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    async with httpx.AsyncClient(
        timeout=8.0,
        follow_redirects=True,
        headers={"User-Agent": "GDGoC-PENS-AutoVerifier/3.0"},
    ) as client:
        raw_results = await asyncio.gather(
            *[
                _run_single_check(
                    client,
                    deployed_url=deployed_url,
                    challenge_code=challenge_code,
                    check=check,
                )
                for check in checks
            ]
        )
    results: list[dict[str, Any]] = []
    for check, raw in zip(checks, raw_results):
        results.append(
            {
                "check_id": int(check["id"]) if check.get("id") is not None else None,
                "check_order": int(check.get("check_order") or 1),
                "title": check.get("title") or CHECK_TYPE_LABELS.get(check.get("check_type"), "Check"),
                "description": check.get("description") or "",
                "check_type": check.get("check_type") or "",
                "passed": bool(raw.get("passed")),
                "points": 1,
                "http_status": raw.get("http_status"),
                "message": raw.get("message") or "",
                "meta": raw.get("meta") or {},
            }
        )
    return results


def _apply_boot_uniqueness(cur, user_id: int, results: list[dict[str, Any]]) -> None:
    for result in results:
        if result.get("check_type") != "status_token_boot":
            continue
        meta = result.get("meta") or {}
        boot_id = str(meta.get("boot_id") or "").strip()
        if not boot_id or not meta.get("token_matched"):
            continue
        cur.execute(f"SELECT user_id FROM device_boots WHERE boot_id = {PH}", (boot_id,))
        row = cur.fetchone()
        if row is None:
            now_dt = _now_wib_naive()
            now_val: Any = now_dt if USE_POSTGRES else now_dt.strftime("%Y-%m-%d %H:%M:%S")
            if USE_POSTGRES:
                cur.execute(
                    """
                    INSERT INTO device_boots (boot_id, user_id, first_seen)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (boot_id) DO NOTHING
                    """,
                    (boot_id, user_id, now_val),
                )
            else:
                cur.execute(
                    "INSERT OR IGNORE INTO device_boots (boot_id, user_id, first_seen) VALUES (?, ?, ?)",
                    (boot_id, user_id, now_val),
                )
            cur.execute(f"SELECT user_id FROM device_boots WHERE boot_id = {PH}", (boot_id,))
            row = cur.fetchone()
        owner_id = int(row["user_id"]) if row is not None else None
        if owner_id is not None and owner_id != user_id:
            result["passed"] = False
            result["message"] = "boot_id sudah dipakai peserta lain (duplikat) — satu server/boot hanya untuk satu peserta."
            meta["boot_duplicate"] = True
        else:
            result["message"] = "token cocok dan boot_id unik."
            meta["boot_claimed"] = True


def _get_lab_checks(cur, lab_id: int) -> list[dict[str, Any]]:
    cur.execute(
        f"""
        SELECT id, lab_id, check_order, title, description, check_type, check_target, points
        FROM lab_checks
        WHERE lab_id = {PH}
        ORDER BY check_order ASC, id ASC
        """,
        (lab_id,),
    )
    checks = rows_to_dicts(cur.fetchall())
    for check in checks:
        check["check_label"] = CHECK_TYPE_LABELS.get(check["check_type"], check["check_type"])
    return checks


def _compute_lab_progress(cur, lab_id: int, user_id: int) -> dict[str, Any]:
    cur.execute(f"SELECT COUNT(*) AS cnt FROM lab_checks WHERE lab_id = {PH}", (lab_id,))
    total_checks = int((cur.fetchone() or {"cnt": 0})["cnt"] or 0)
    cur.execute(
        f"""
        SELECT passed_count, total_checks, score, total_points, created_at
        FROM verifications
        WHERE lab_id = {PH} AND user_id = {PH}
        ORDER BY passed_count DESC, created_at ASC, id ASC
        LIMIT 1
        """,
        (lab_id, user_id),
    )
    best = row_to_dict(cur.fetchone())
    completed_count = min(int(best["passed_count"] or 0), total_checks) if best else 0
    total_points = total_checks
    earned_points = completed_count
    progress_pct = round((completed_count / total_checks) * 100) if total_checks else 0
    all_passed = total_checks > 0 and completed_count >= total_checks
    return {
        "total_checks": total_checks,
        "total_steps": total_checks,
        "completed_count": completed_count,
        "progress_pct": progress_pct,
        "total_points": total_points,
        "earned_points": earned_points,
        "all_passed": all_passed,
    }


def _get_latest_verification(cur, lab_id: int, user_id: int) -> dict[str, Any] | None:
    cur.execute(
        f"""
        SELECT id, user_id, lab_id, deployed_url, passed_count, total_checks, score, total_points,
               boot_id, token_matched, created_at
        FROM verifications
        WHERE lab_id = {PH} AND user_id = {PH}
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        """,
        (lab_id, user_id),
    )
    verification = row_to_dict(cur.fetchone())
    if not verification:
        return None
    verification["created_at"] = format_timestamp(verification.get("created_at"))
    verification["token_matched"] = bool(verification.get("token_matched"))
    cur.execute(
        f"""
        SELECT id, check_id, check_order, title, check_type, passed, points, http_status, message
        FROM verification_results
        WHERE verification_id = {PH}
        ORDER BY check_order ASC, id ASC
        """,
        (verification["id"],),
    )
    results = rows_to_dicts(cur.fetchall())
    for item in results:
        item["passed"] = bool(item["passed"])
    verification["results"] = results
    verification["all_passed"] = bool(
        verification["total_checks"] and verification["passed_count"] >= verification["total_checks"]
    )
    return verification


def _leaderboard_rows(cur, lab_id: int) -> list[dict[str, Any]]:
    non_admin_val: Any = False if USE_POSTGRES else 0
    cur.execute(
        f"""
        SELECT v.id, v.user_id, v.passed_count, v.total_checks, v.score, v.total_points,
               v.deployed_url, v.created_at, v.token_matched,
               u.name AS user_name, u.email AS user_email, u.challenge_code
        FROM verifications v
        JOIN users u ON u.id = v.user_id
        WHERE v.lab_id = {PH} AND u.is_admin = {PH}
        ORDER BY v.created_at ASC, v.id ASC
        """,
        (lab_id, non_admin_val),
    )
    rows = rows_to_dicts(cur.fetchall())
    best_by_user: dict[int, dict[str, Any]] = {}
    for row in rows:
        uid = int(row["user_id"])
        score = int(row["score"] or row["passed_count"] or 0)
        current = best_by_user.get(uid)
        if current is None:
            best_by_user[uid] = row
            continue
        current_score = int(current["score"] or current["passed_count"] or 0)
        if score > current_score:
            best_by_user[uid] = row

    def sort_key(row: dict[str, Any]):
        ts = _parse_db_timestamp(row.get("created_at"))
        score = int(row.get("score") or row.get("passed_count") or 0)
        return (-score, ts or datetime.min, int(row["id"]))

    ranked = sorted(best_by_user.values(), key=sort_key)
    for index, row in enumerate(ranked, start=1):
        row["rank"] = index
        row["score"] = int(row.get("score") or row.get("passed_count") or 0)
        row["passed_count"] = int(row.get("passed_count") or 0)
        row["total_checks"] = int(row.get("total_checks") or 0)
        row["total_points"] = int(row.get("total_points") or row.get("total_checks") or 0)
        row["created_at"] = format_timestamp(row.get("created_at"))
        row["user_name"] = row.get("user_name") or str(row.get("user_email", "")).split("@")[0]
    return ranked


def _get_user_rank(cur, user_id: int, lab_id: int) -> int | None:
    for row in _leaderboard_rows(cur, lab_id):
        if int(row["user_id"]) == int(user_id):
            return int(row["rank"])
    return None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        init_db()
    except Exception as exc:
        print(f"[startup] Database init deferred: {exc}")
    yield


app = FastAPI(title="GDGoC PENS Skills & Auto Verifier", lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    same_site="lax",
    https_only=False,
)

STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["fmt_ts"] = format_timestamp
templates.env.filters["render_md"] = render_md_filter
templates.env.globals["CHECK_TYPE_LABELS"] = CHECK_TYPE_LABELS


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return RedirectResponse(url="/static/gdglogo.svg")


@app.get("/api/health")
async def health():
    return JSONResponse(
        {
            "status": "ok",
            "database": "postgres" if USE_POSTGRES else "sqlite",
            "google_oauth": GOOGLE_OAUTH_ENABLED,
            "turnstile_enabled": bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY),
        }
    )


@app.get("/", response_class=HTMLResponse)
async def index(request: Request, tab: str = "login"):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/admin" if user["is_admin"] else "/dashboard", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "active_tab": "register" if tab == "register" else "login",
            "google_oauth_enabled": GOOGLE_OAUTH_ENABLED,
            "turnstile_site_key": TURNSTILE_SITE_KEY,
            "flash": pop_flash(request),
        },
    )


@app.post("/auth/register")
async def register(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    name: str = Form(""),
    full_name: str = Form(""),
    username: str = Form(""),
    cf_turnstile_response: str = Form("", alias="cf-turnstile-response"),
):
    if not await verify_turnstile(cf_turnstile_response):
        set_flash(request, "error", "Verifikasi keamanan Cloudflare Turnstile gagal. Silakan centang ulang.")
        return RedirectResponse(url="/?tab=register", status_code=303)

    ensure_db_initialized()
    clean_email = email.strip().lower()
    clean_name = (name or full_name or username or clean_email.split("@")[0]).strip()

    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        set_flash(request, "error", "Please enter a valid email address.")
        return RedirectResponse(url="/?tab=register", status_code=303)
    if len(password) < 4:
        set_flash(request, "error", "Password must be at least 4 characters long.")
        return RedirectResponse(url="/?tab=register", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id FROM users WHERE LOWER(email) = LOWER({PH})", (clean_email,))
            if cur.fetchone() is not None:
                set_flash(request, "error", "Email is already registered. Please sign in instead.")
                return RedirectResponse(url="/?tab=login", status_code=303)

            challenge_code = generate_unique_challenge_code(cur)
            new_user_id = _insert_user(
                cur,
                name=clean_name,
                email=clean_email,
                password_hash=hash_password(password),
                google_id=None,
                challenge_code=challenge_code,
                is_admin=False,
            )
        conn.commit()

    request.session.clear()
    request.session["user_id"] = new_user_id
    request.session["is_admin"] = False
    set_flash(request, "success", f"Welcome to GDGoC PENS Labs! Your challenge code is {challenge_code}.")
    return RedirectResponse(url="/dashboard", status_code=303)


@app.post("/auth/login")
async def login(
    request: Request,
    identifier: str = Form(""),
    email: str = Form(""),
    username: str = Form(""),
    password: str = Form(...),
    cf_turnstile_response: str = Form("", alias="cf-turnstile-response"),
):
    if not await verify_turnstile(cf_turnstile_response):
        set_flash(request, "error", "Verifikasi keamanan Cloudflare Turnstile gagal. Silakan centang ulang.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    ensure_db_initialized()
    login_id = (identifier or email or username).strip()
    if not login_id or not password:
        set_flash(request, "error", "Please enter your email/username and password.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            if _user_has_username_col:
                cur.execute(
                    f"""
                    SELECT id, name, email, password_hash, is_admin
                    FROM users
                    WHERE LOWER(email) = LOWER({PH}) OR LOWER(username) = LOWER({PH})
                    """,
                    (login_id, login_id),
                )
            else:
                cur.execute(
                    f"""
                    SELECT id, name, email, password_hash, is_admin
                    FROM users
                    WHERE LOWER(email) = LOWER({PH})
                    """,
                    (login_id,),
                )
            user = row_to_dict(cur.fetchone())

    if not user:
        set_flash(request, "error", "Invalid email/username or password.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    if not user.get("password_hash"):
        set_flash(request, "error", "This account uses Google Sign-In. Please click 'Sign in with Google'.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    if not verify_password(password, user["password_hash"]):
        set_flash(request, "error", "Invalid email/username or password.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    is_admin = bool(user["is_admin"])
    request.session.clear()
    request.session["user_id"] = user["id"]
    request.session["is_admin"] = is_admin
    return RedirectResponse(url="/admin" if is_admin else "/dashboard", status_code=303)


@app.get("/auth/google")
async def auth_google(request: Request):
    if not GOOGLE_OAUTH_ENABLED:
        set_flash(
            request,
            "error",
            "Google OAuth belum dikonfigurasi. Isi GOOGLE_CLIENT_ID dan GOOGLE_CLIENT_SECRET di environment variable, atau masuk dengan email & password.",
        )
        return RedirectResponse(url="/?tab=login", status_code=303)

    redirect_uri = str(request.url_for("auth_google_callback"))
    if request.headers.get("x-forwarded-proto") == "https" and redirect_uri.startswith("http://"):
        redirect_uri = "https://" + redirect_uri[len("http://") :]
    return await oauth.google.authorize_redirect(request, redirect_uri)


@app.get("/auth/google/callback", name="auth_google_callback")
async def auth_google_callback(request: Request):
    if not GOOGLE_OAUTH_ENABLED:
        set_flash(request, "error", "Google OAuth belum dikonfigurasi.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    try:
        token = await oauth.google.authorize_access_token(request)
        userinfo = token.get("userinfo")
        if not userinfo:
            userinfo = await oauth.google.userinfo(token=token)
    except Exception as exc:
        set_flash(request, "error", f"Google Sign-In failed: {exc}")
        return RedirectResponse(url="/?tab=login", status_code=303)

    google_id = str(userinfo.get("sub", "")).strip()
    email = str(userinfo.get("email", "")).strip().lower()
    display_name = str(userinfo.get("name", "")).strip() or (email.split("@")[0] if email else "Participant")

    if not email:
        set_flash(request, "error", "Google account did not return an email address.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    ensure_db_initialized()
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id, name, email, google_id, is_admin FROM users WHERE LOWER(email) = LOWER({PH})",
                (email,),
            )
            user = row_to_dict(cur.fetchone())
            if user is None:
                challenge_code = generate_unique_challenge_code(cur)
                user_id = _insert_user(
                    cur,
                    name=display_name,
                    email=email,
                    password_hash=None,
                    google_id=google_id,
                    challenge_code=challenge_code,
                    is_admin=False,
                )
                is_admin = False
                flash_msg = f"Signed in with Google! Your challenge code is {challenge_code}."
            else:
                user_id = int(user["id"])
                is_admin = bool(user["is_admin"])
                if google_id and not user.get("google_id"):
                    cur.execute(f"UPDATE users SET google_id = {PH} WHERE id = {PH}", (google_id, user_id))
                if display_name and not user.get("name"):
                    cur.execute(f"UPDATE users SET name = {PH} WHERE id = {PH}", (display_name, user_id))
                flash_msg = ""
        conn.commit()

    request.session.clear()
    request.session["user_id"] = user_id
    request.session["is_admin"] = is_admin
    if flash_msg:
        set_flash(request, "success", flash_msg)
    return RedirectResponse(url="/admin" if is_admin else "/dashboard", status_code=303)


@app.get("/auth/logout")
@app.post("/auth/logout")
async def logout(request: Request):
    request.session.clear()
    set_flash(request, "success", "You have been logged out.")
    return RedirectResponse(url="/", status_code=303)


@app.post("/profile/url")
async def update_deployed_url(
    request: Request,
    deployed_url: str = Form(""),
    next_url: str = Form("/dashboard"),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    target_redirect = safe_next_url(next_url, "/dashboard")
    try:
        clean_url = normalize_url(deployed_url) if deployed_url.strip() else ""
    except ValueError as exc:
        set_flash(request, "error", str(exc))
        return RedirectResponse(url=target_redirect, status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"UPDATE users SET deployed_url = {PH} WHERE id = {PH}", (clean_url, user["id"]))
        conn.commit()

    if clean_url:
        set_flash(request, "success", f"Deployed URL saved: {clean_url}")
    else:
        set_flash(request, "success", "Deployed URL cleared.")
    return RedirectResponse(url=target_redirect, status_code=303)


@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "user": user,
            "flash": pop_flash(request),
        },
    )


@app.post("/profile")
async def update_profile(
    request: Request,
    name: str = Form(""),
    username: str = Form(""),
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
    confirm_name: str = Form(""),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    clean_name = name.strip()
    clean_username = username.strip()
    if not clean_name:
        set_flash(request, "error", "Nama lengkap wajib diisi.")
        return RedirectResponse(url="/profile", status_code=303)
    if len(clean_name) < 2:
        set_flash(request, "error", "Nama lengkap terlalu pendek. Gunakan nama lengkap untuk sertifikat.")
        return RedirectResponse(url="/profile", status_code=303)
    if len(clean_name) > 100:
        set_flash(request, "error", "Nama maksimal 100 karakter.")
        return RedirectResponse(url="/profile", status_code=303)
    if not re.search(r"[A-Za-z]", clean_name):
        set_flash(request, "error", "Nama lengkap harus berisi huruf.")
        return RedirectResponse(url="/profile", status_code=303)
    if clean_name.lower() == clean_username.lower():
        set_flash(
            request,
            "error",
            "Nama lengkap tidak boleh sama dengan username. Gunakan nama asli/lengkap untuk sertifikat.",
        )
        return RedirectResponse(url="/profile", status_code=303)
    name_changed = clean_name != (user.get("name") or "").strip()
    if name_changed and confirm_name != "1":
        set_flash(
            request,
            "error",
            "Centang konfirmasi bahwa nama untuk sertifikat sudah benar sebelum menyimpan.",
        )
        return RedirectResponse(url="/profile", status_code=303)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", clean_username):
        set_flash(
            request,
            "error",
            "Username harus 3-30 karakter dan hanya boleh berisi huruf, angka, titik, underscore, atau dash.",
        )
        return RedirectResponse(url="/profile", status_code=303)

    update_password = False
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH}) AND id <> {PH}",
                (clean_username, int(user["id"])),
            )
            if cur.fetchone() is not None:
                set_flash(request, "error", "Username sudah dipakai. Pilih username lain.")
                return RedirectResponse(url="/profile", status_code=303)

            cur.execute(f"SELECT password_hash FROM users WHERE id = {PH}", (int(user["id"]),))
            row = row_to_dict(cur.fetchone())
            stored_hash = row.get("password_hash") if row else None

            if not stored_hash and new_password:
                set_flash(request, "error", "Akun ini menggunakan Google Sign-In; password tidak dapat diubah di sini.")
                return RedirectResponse(url="/profile", status_code=303)

            if stored_hash and new_password:
                if len(new_password) < 4:
                    set_flash(request, "error", "Password baru minimal 4 karakter.")
                    return RedirectResponse(url="/profile", status_code=303)
                if new_password != confirm_password:
                    set_flash(request, "error", "Konfirmasi password baru tidak cocok.")
                    return RedirectResponse(url="/profile", status_code=303)
                if not current_password or not verify_password(current_password, stored_hash):
                    set_flash(request, "error", "Password saat ini salah.")
                    return RedirectResponse(url="/profile", status_code=303)
                update_password = True

            if update_password:
                cur.execute(
                    f"UPDATE users SET name = {PH}, username = {PH}, password_hash = {PH} WHERE id = {PH}",
                    (clean_name, clean_username, hash_password(new_password), int(user["id"])),
                )
            else:
                cur.execute(
                    f"UPDATE users SET name = {PH}, username = {PH} WHERE id = {PH}",
                    (clean_name, clean_username, int(user["id"])),
                )
            if _user_has_full_name_col:
                cur.execute(
                    f"UPDATE users SET full_name = {PH} WHERE id = {PH}",
                    (clean_name, int(user["id"])),
                )
        conn.commit()

    set_flash(
        request,
        "success",
        "Profil dan password berhasil diperbarui." if update_password else "Profil berhasil diperbarui.",
    )
    return RedirectResponse(url="/profile", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    pub_val: Any = True if USE_POSTGRES else 1
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, slug, title, description, difficulty, duration_minutes, is_published, created_at
                FROM labs
                WHERE is_published = {PH}
                ORDER BY id ASC
                """,
                (pub_val,),
            )
            labs = rows_to_dicts(cur.fetchall())

            for lab in labs:
                prog = _compute_lab_progress(cur, int(lab["id"]), int(user["id"]))
                lab.update(prog)

    total_labs = len(labs)
    completed_labs = sum(1 for l in labs if l["all_passed"])
    total_earned_points = sum(int(l["earned_points"]) for l in labs)

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": user,
            "labs": labs,
            "summary": {
                "total_labs": total_labs,
                "completed_labs": completed_labs,
                "total_earned_points": total_earned_points,
            },
            "flash": pop_flash(request),
        },
    )


@app.get("/labs/{lab_id}", response_class=HTMLResponse)
async def lab_detail(request: Request, lab_id: int):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, slug, title, description, difficulty, duration_minutes, is_published, created_at
                FROM labs
                WHERE id = {PH}
                """,
                (lab_id,),
            )
            lab = row_to_dict(cur.fetchone())
            if not lab or (not bool(lab["is_published"]) and not user["is_admin"]):
                raise HTTPException(status_code=404, detail="Lab not found.")

            checks = _get_lab_checks(cur, lab_id)
            latest = _get_latest_verification(cur, lab_id, int(user["id"]))
            rank = _get_user_rank(cur, int(user["id"]), lab_id) if latest else None
            progress = _compute_lab_progress(cur, lab_id, int(user["id"]))

    result_by_check: dict[int, dict[str, Any]] = {}
    if latest:
        for item in latest["results"]:
            if item.get("check_id") is not None:
                result_by_check[int(item["check_id"])] = item
    for check in checks:
        item = result_by_check.get(int(check["id"]))
        check["initial_passed"] = item["passed"] if item else None
        check["initial_message"] = item["message"] if item else ""

    cooldown_remaining = 0
    if latest:
        last_dt = _parse_db_timestamp(latest.get("created_at"))
        if last_dt is not None:
            elapsed = (_now_wib_naive() - last_dt).total_seconds()
            cooldown_remaining = max(0, int(RATE_LIMIT_SECONDS - elapsed))

    return templates.TemplateResponse(
        request=request,
        name="lab_detail.html",
        context={
            "user": user,
            "lab": lab,
            "checks": checks,
            "latest_verification": latest,
            "rank": rank,
            "progress": progress,
            "cooldown_remaining": cooldown_remaining,
            "turnstile_site_key": TURNSTILE_SITE_KEY,
            "flash": pop_flash(request),
        },
    )


@app.post("/labs/{lab_id}/verify")
async def verify_lab(
    request: Request,
    lab_id: int,
    deployed_url: str = Form(""),
    cf_turnstile_response: str = Form("", alias="cf-turnstile-response"),
):
    user = get_current_user(request)
    wants_json = "application/json" in request.headers.get("accept", "") or request.headers.get("x-requested-with") == "fetch"
    if not user:
        if wants_json:
            return JSONResponse({"error": "Authentication required."}, status_code=401)
        return RedirectResponse(url="/", status_code=303)

    def fail(message: str, status_code: int = 400, retry_after: int = 0):
        if wants_json:
            payload: dict[str, Any] = {"error": message}
            if retry_after:
                payload["retry_after"] = retry_after
            return JSONResponse(payload, status_code=status_code)
        set_flash(request, "error", message)
        return RedirectResponse(url=f"/labs/{lab_id}", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id, is_published, title FROM labs WHERE id = {PH}", (lab_id,))
            lab = row_to_dict(cur.fetchone())
            if not lab or (not bool(lab["is_published"]) and not user["is_admin"]):
                raise HTTPException(status_code=404, detail="Lab not found.")
            checks = _get_lab_checks(cur, lab_id)
            cur.execute(
                f"""
                SELECT created_at
                FROM verifications
                WHERE lab_id = {PH} AND user_id = {PH}
                ORDER BY created_at DESC, id DESC
                LIMIT 1
                """,
                (lab_id, int(user["id"])),
            )
            last_row = row_to_dict(cur.fetchone())

    if not checks:
        return fail("Lab ini belum memiliki kategori verifikasi.", 400)

    if last_row is not None:
        last_dt = _parse_db_timestamp(last_row.get("created_at"))
        if last_dt is not None:
            elapsed = (_now_wib_naive() - last_dt).total_seconds()
            remaining = int(RATE_LIMIT_SECONDS - elapsed)
            if remaining > 0:
                return fail(
                    f"Rate limit aktif. Tunggu {_format_retry_after(remaining)} sebelum submit ulang.",
                    429,
                    remaining,
                )

    if not await verify_turnstile(cf_turnstile_response):
        return fail("Verifikasi keamanan Cloudflare Turnstile gagal. Silakan centang ulang.", 403)

    target_url = (user.get("deployed_url") or "").strip()
    if deployed_url.strip():
        try:
            target_url = normalize_url(deployed_url)
        except ValueError as exc:
            return fail(str(exc), 400)
        with get_conn() as conn:
            with get_cursor(conn) as cur:
                cur.execute(
                    f"UPDATE users SET deployed_url = {PH} WHERE id = {PH}",
                    (target_url, int(user["id"])),
                )
            conn.commit()
    if not target_url:
        return fail("Masukkan dan simpan Deployed URL terlebih dahulu.", 400)

    results = await run_all_checks(
        deployed_url=target_url,
        challenge_code=user["challenge_code"],
        checks=checks,
    )

    boot_id = ""
    token_matched = False
    for item in results:
        if item.get("check_type") == "status_token_boot":
            meta = item.get("meta") or {}
            boot_id = str(meta.get("boot_id") or "")
            token_matched = bool(meta.get("token_matched"))

    now_dt = _now_wib_naive()
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
    now_val: Any = now_dt if USE_POSTGRES else now_str
    total_checks = len(results)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            _apply_boot_uniqueness(cur, int(user["id"]), results)
            passed_count = sum(1 for item in results if item.get("passed"))
            token_val: Any = token_matched if USE_POSTGRES else int(token_matched)
            if USE_POSTGRES:
                cur.execute(
                    """
                    INSERT INTO verifications
                        (user_id, lab_id, deployed_url, passed_count, total_checks, score, total_points,
                         boot_id, token_matched, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        int(user["id"]),
                        lab_id,
                        target_url,
                        passed_count,
                        total_checks,
                        passed_count,
                        total_checks,
                        boot_id or None,
                        token_val,
                        now_val,
                    ),
                )
                verification_id = int(cur.fetchone()["id"])
            else:
                cur.execute(
                    """
                    INSERT INTO verifications
                        (user_id, lab_id, deployed_url, passed_count, total_checks, score, total_points,
                         boot_id, token_matched, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(user["id"]),
                        lab_id,
                        target_url,
                        passed_count,
                        total_checks,
                        passed_count,
                        total_checks,
                        boot_id or None,
                        token_val,
                        now_val,
                    ),
                )
                verification_id = int(cur.lastrowid)

            for item in results:
                passed_val: Any = item["passed"] if USE_POSTGRES else int(item["passed"])
                cur.execute(
                    f"""
                    INSERT INTO verification_results
                        (verification_id, check_id, check_order, title, check_type, passed, points,
                         http_status, message, created_at)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    """,
                    (
                        verification_id,
                        item.get("check_id"),
                        item["check_order"],
                        item["title"],
                        item["check_type"],
                        passed_val,
                        int(item.get("points") or 1),
                        item.get("http_status"),
                        item.get("message") or "",
                        now_val,
                    ),
                )
            rank = _get_user_rank(cur, int(user["id"]), lab_id)
        conn.commit()

    all_passed = total_checks > 0 and passed_count == total_checks
    next_allowed_dt = now_dt + timedelta(seconds=RATE_LIMIT_SECONDS)
    next_allowed_at = next_allowed_dt.strftime("%Y-%m-%d %H:%M:%S")
    response_results = [
        {
            "check_id": item.get("check_id"),
            "check_order": item["check_order"],
            "title": item["title"],
            "check_type": item["check_type"],
            "passed": bool(item["passed"]),
            "points": int(item.get("points") or 1),
            "http_status": item.get("http_status"),
            "message": "Passed" if item["passed"] else "Failed",
        }
        for item in results
    ]

    if wants_json:
        return JSONResponse(
            {
                "verification_id": verification_id,
                "status": "COMPLETED",
                "passed_count": passed_count,
                "total_checks": total_checks,
                "score": passed_count,
                "total_points": total_checks,
                "rank": rank,
                "results": response_results,
                "submitted_at": now_str,
                "next_allowed_at": next_allowed_at,
                "cooldown_seconds": RATE_LIMIT_SECONDS,
                "stamp": "shipcheck" if all_passed else "needs work",
            }
        )

    set_flash(
        request,
        "success" if all_passed else "error",
        f"Verifikasi selesai: {passed_count}/{total_checks} lolos" + (f" • Rank #{rank}" if rank else "") + ".",
    )
    return RedirectResponse(url=f"/labs/{lab_id}", status_code=303)


@app.get("/leaderboard", response_class=HTMLResponse)
async def leaderboard(request: Request, lab_id: int | None = None):
    user = get_current_user(request)
    pub_val: Any = True if USE_POSTGRES else 1
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, title, description, difficulty, duration_minutes
                FROM labs
                WHERE is_published = {PH}
                ORDER BY id ASC
                """,
                (pub_val,),
            )
            labs = rows_to_dicts(cur.fetchall())

            selected_lab_id = None
            if labs:
                if lab_id is not None and any(int(lab["id"]) == lab_id for lab in labs):
                    selected_lab_id = lab_id
                else:
                    selected_lab_id = int(labs[0]["id"])

            selected_lab = None
            total_checks = 0
            rows: list[dict[str, Any]] = []
            if selected_lab_id is not None:
                selected_lab = next((lab for lab in labs if int(lab["id"]) == selected_lab_id), None)
                cur.execute(f"SELECT COUNT(*) AS cnt FROM lab_checks WHERE lab_id = {PH}", (selected_lab_id,))
                total_checks = int((cur.fetchone() or {"cnt": 0})["cnt"] or 0)
                rows = _leaderboard_rows(cur, selected_lab_id)

    return templates.TemplateResponse(
        request=request,
        name="leaderboard.html",
        context={
            "user": user,
            "labs": labs,
            "selected_lab_id": selected_lab_id,
            "selected_lab": selected_lab,
            "rows": rows,
            "total_checks": total_checks,
            "flash": pop_flash(request),
        },
    )


@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request, tab: str = "overview", lab_id: int | None = None):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)
    if not user["is_admin"]:
        return RedirectResponse(url="/dashboard", status_code=303)

    active_tab = tab if tab in ("overview", "labs", "history") else "overview"

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            non_admin_val: Any = False if USE_POSTGRES else 0
            cur.execute(
                f"""
                SELECT id, name, email, google_id, challenge_code, deployed_url, created_at
                FROM users
                WHERE is_admin = {PH}
                ORDER BY created_at DESC, id DESC
                """,
                (non_admin_val,),
            )
            participants = rows_to_dicts(cur.fetchall())

            cur.execute(
                """
                SELECT id, slug, title, description, difficulty, duration_minutes, is_published, created_at
                FROM labs
                ORDER BY id ASC
                """
            )
            labs = rows_to_dicts(cur.fetchall())

            cur.execute(
                """
                SELECT id, lab_id, check_order, title, description, check_type, check_target, points
                FROM lab_checks
                ORDER BY lab_id ASC, check_order ASC, id ASC
                """
            )
            all_checks = rows_to_dicts(cur.fetchall())

            checks_by_lab: dict[int, list[dict[str, Any]]] = {}
            for ch in all_checks:
                ch["check_label"] = CHECK_TYPE_LABELS.get(ch["check_type"], ch["check_type"])
                checks_by_lab.setdefault(int(ch["lab_id"]), []).append(ch)

            for lab in labs:
                lab["is_published"] = bool(lab["is_published"])
                lab["checks"] = checks_by_lab.get(int(lab["id"]), [])
                lab["steps"] = lab["checks"]
                lab["total_points"] = len(lab["checks"])

            published_labs = [l for l in labs if l["is_published"]]

            cur.execute(
                """
                SELECT user_id, lab_id, passed_count, total_checks, score, total_points, created_at
                FROM verifications
                ORDER BY created_at ASC, id ASC
                """
            )
            verification_rows = rows_to_dicts(cur.fetchall())
            best_by_user_lab: dict[tuple[int, int], dict[str, Any]] = {}
            has_verification: set[tuple[int, int]] = set()
            for vr in verification_rows:
                if vr["lab_id"] is None:
                    continue
                key = (int(vr["user_id"]), int(vr["lab_id"]))
                has_verification.add(key)
                current_best = best_by_user_lab.get(key)
                if current_best is None or int(vr["passed_count"] or 0) > int(current_best["passed_count"] or 0):
                    best_by_user_lab[key] = vr

            passed_participant_ids: set[int] = set()
            for p in participants:
                uid = int(p["id"])
                labs_done = 0
                checks_done = 0
                total_checks_all_labs = 0
                any_run = False
                for lab in published_labs:
                    lid = int(lab["id"])
                    lab_check_count = len(lab["checks"])
                    best = best_by_user_lab.get((uid, lid))
                    user_done = min(int(best["passed_count"] or 0), lab_check_count) if best else 0
                    checks_done += user_done
                    total_checks_all_labs += lab_check_count
                    if (uid, lid) in has_verification:
                        any_run = True
                    if lab_check_count > 0 and user_done >= lab_check_count:
                        labs_done += 1
                        passed_participant_ids.add(uid)
                p["labs_done"] = labs_done
                p["total_labs"] = len(published_labs)
                p["checks_done"] = checks_done
                p["total_checks"] = total_checks_all_labs
                p["steps_done"] = checks_done
                p["total_steps"] = total_checks_all_labs
                if labs_done > 0:
                    p["overall_status"] = "PASSED"
                elif checks_done > 0 or any_run:
                    p["overall_status"] = "IN PROGRESS"
                else:
                    p["overall_status"] = "NOT STARTED"

            cur.execute(
                """
                SELECT v.id, v.deployed_url, v.passed_count, v.total_checks, v.score, v.total_points,
                       v.created_at,
                       u.name AS user_name, u.email AS user_email, u.challenge_code,
                       l.title AS lab_title
                FROM verifications v
                JOIN users u ON u.id = v.user_id
                LEFT JOIN labs l ON l.id = v.lab_id
                ORDER BY v.created_at DESC, v.id DESC
                LIMIT 500
                """
            )
            history = rows_to_dicts(cur.fetchall())
            for h in history:
                total_c = int(h.get("total_checks") or 0)
                passed_c = int(h.get("passed_count") or 0)
                h["status"] = "PASSED" if (total_c > 0 and passed_c >= total_c) else "FAILED"
                h["notes"] = f"{passed_c}/{total_c} checks passed • {h.get('score', 0)}/{h.get('total_points', total_c)} pts"
                h["checked_at"] = h.get("created_at")
                h["lab_title"] = h.get("lab_title") or "Deleted Lab"
                h["step_title"] = None
                h["step_order"] = None

            cur.execute("SELECT COUNT(*) AS cnt FROM verifications")
            total_verifications = int((cur.fetchone() or {"cnt": 0})["cnt"] or 0)

    selected_lab_id = 0
    if labs:
        if lab_id is not None and any(int(l["id"]) == lab_id for l in labs):
            selected_lab_id = lab_id
        elif lab_id == 0:
            selected_lab_id = 0
        else:
            selected_lab_id = int(labs[0]["id"])

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "user": user,
            "active_tab": active_tab,
            "selected_lab_id": selected_lab_id,
            "participants": participants,
            "labs": labs,
            "history": history,
            "stats": {
                "total_participants": len(participants),
                "total_passed_participants": len(passed_participant_ids),
                "active_labs": len(published_labs),
                "total_submissions": total_verifications,
            },
            "db_mode": "PostgreSQL (Neon)" if USE_POSTGRES else "SQLite (local)",
            "google_oauth_enabled": GOOGLE_OAUTH_ENABLED,
            "flash": pop_flash(request),
        },
    )


@app.post("/admin/participants/{user_id}/name")
async def admin_update_participant_name(request: Request, user_id: int, name: str = Form("")):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_name = name.strip()
    if not clean_name:
        set_flash(request, "error", "Nama peserta wajib diisi.")
        return RedirectResponse(url="/admin?tab=overview", status_code=303)
    if len(clean_name) < 2:
        set_flash(request, "error", "Nama peserta terlalu pendek.")
        return RedirectResponse(url="/admin?tab=overview", status_code=303)
    if len(clean_name) > 100:
        set_flash(request, "error", "Nama peserta maksimal 100 karakter.")
        return RedirectResponse(url="/admin?tab=overview", status_code=303)
    if not re.search(r"[A-Za-z]", clean_name):
        set_flash(request, "error", "Nama peserta harus berisi huruf.")
        return RedirectResponse(url="/admin?tab=overview", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id, name FROM users WHERE id = {PH}", (user_id,))
            target = row_to_dict(cur.fetchone())
            if not target:
                raise HTTPException(status_code=404, detail="Participant not found.")
            cur.execute(f"UPDATE users SET name = {PH} WHERE id = {PH}", (clean_name, user_id))
            if _user_has_full_name_col:
                cur.execute(f"UPDATE users SET full_name = {PH} WHERE id = {PH}", (clean_name, user_id))
        conn.commit()

    set_flash(request, "success", f"Nama peserta diperbarui menjadi '{clean_name}'.")
    return RedirectResponse(url="/admin?tab=overview", status_code=303)


@app.post("/admin/labs")
async def admin_create_lab(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    difficulty: str = Form("Beginner"),
    duration_minutes: int = Form(45),
    is_published: str = Form(""),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Lab title is required.")
        return RedirectResponse(url="/admin?tab=labs&lab_id=0", status_code=303)

    clean_diff = difficulty if difficulty in VALID_DIFFICULTIES else "Beginner"
    clean_dur = max(5, min(600, int(duration_minutes or 45)))
    pub_bool = is_published.strip().lower() in ("1", "true", "on", "yes")
    pub_val: Any = pub_bool if USE_POSTGRES else int(pub_bool)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            slug = generate_unique_slug(cur, clean_title)
            if USE_POSTGRES:
                cur.execute(
                    f"""
                    INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    RETURNING id
                    """,
                    (slug, clean_title, description.strip(), clean_diff, clean_dur, pub_val),
                )
                new_lab_id = int(cur.fetchone()["id"])
            else:
                cur.execute(
                    f"""
                    INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    """,
                    (slug, clean_title, description.strip(), clean_diff, clean_dur, pub_val),
                )
                new_lab_id = int(cur.lastrowid)
        conn.commit()

    state_label = "Published" if pub_bool else "Draft"
    set_flash(request, "success", f"Lab '{clean_title}' created as {state_label} (slug: {slug}).")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={new_lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/edit")
async def admin_edit_lab(
    request: Request,
    lab_id: int,
    title: str = Form(...),
    description: str = Form(""),
    difficulty: str = Form("Beginner"),
    duration_minutes: int = Form(45),
    is_published: str = Form(""),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Lab title is required.")
        return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)

    clean_diff = difficulty if difficulty in VALID_DIFFICULTIES else "Beginner"
    clean_dur = max(5, min(600, int(duration_minutes or 45)))
    pub_bool = is_published.strip().lower() in ("1", "true", "on", "yes")
    pub_val: Any = pub_bool if USE_POSTGRES else int(pub_bool)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id FROM labs WHERE id = {PH}", (lab_id,))
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Lab not found.")
            cur.execute(
                f"""
                UPDATE labs
                SET title = {PH}, description = {PH}, difficulty = {PH}, duration_minutes = {PH}, is_published = {PH}
                WHERE id = {PH}
                """,
                (clean_title, description.strip(), clean_diff, clean_dur, pub_val, lab_id),
            )
        conn.commit()

    set_flash(request, "success", f"Lab '{clean_title}' berhasil diperbarui.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/toggle-publish")
@app.post("/admin/labs/{lab_id}/toggle")
async def admin_toggle_lab(request: Request, lab_id: int):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id, is_published, title FROM labs WHERE id = {PH}", (lab_id,))
            lab = row_to_dict(cur.fetchone())
            if not lab:
                raise HTTPException(status_code=404, detail="Lab not found.")
            new_state = not bool(lab["is_published"])
            new_val: Any = new_state if USE_POSTGRES else int(new_state)
            cur.execute(f"UPDATE labs SET is_published = {PH} WHERE id = {PH}", (new_val, lab_id))
        conn.commit()

    set_flash(request, "success", f"Lab '{lab['title']}' is now {'Published' if new_state else 'Draft (hidden)'}.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/delete")
async def admin_delete_lab(request: Request, lab_id: int):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"DELETE FROM verification_results WHERE verification_id IN (SELECT id FROM verifications WHERE lab_id = {PH})",
                (lab_id,),
            )
            cur.execute(f"DELETE FROM verifications WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM lab_checks WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"UPDATE submissions SET lab_id = NULL, step_id = NULL WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM step_progress WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM lab_steps WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM labs WHERE id = {PH}", (lab_id,))
        conn.commit()

    set_flash(request, "success", "Lab along with its checks, verifications, and progress records has been deleted.")
    return RedirectResponse(url="/admin?tab=labs", status_code=303)


@app.post("/admin/labs/{lab_id}/checks")
async def admin_create_check(
    request: Request,
    lab_id: int,
    check_order: int = Form(1),
    title: str = Form(...),
    description: str = Form(""),
    check_type: str = Form("http_200"),
    check_target: str = Form(""),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Check title is required.")
        return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)

    clean_check = check_type if check_type in VALID_CHECK_TYPES else "http_200"
    clean_order = max(1, int(check_order or 1))

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id FROM labs WHERE id = {PH}", (lab_id,))
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Lab not found.")
            cur.execute(
                f"""
                INSERT INTO lab_checks (lab_id, check_order, title, description, check_type, check_target, points)
                VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                """,
                (lab_id, clean_order, clean_title, description.strip(), clean_check, check_target.strip(), 1),
            )
        conn.commit()

    set_flash(request, "success", f"Check '{clean_title}' added.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/checks/{check_id}/edit")
async def admin_edit_check(
    request: Request,
    lab_id: int,
    check_id: int,
    check_order: int = Form(1),
    title: str = Form(...),
    description: str = Form(""),
    check_type: str = Form("http_200"),
    check_target: str = Form(""),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Check title is required.")
        return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)

    clean_check = check_type if check_type in VALID_CHECK_TYPES else "http_200"
    clean_order = max(1, int(check_order or 1))

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id FROM lab_checks WHERE id = {PH} AND lab_id = {PH}",
                (check_id, lab_id),
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Check not found.")
            cur.execute(
                f"""
                UPDATE lab_checks
                SET check_order = {PH}, title = {PH}, description = {PH},
                    check_type = {PH}, check_target = {PH}, points = {PH}
                WHERE id = {PH} AND lab_id = {PH}
                """,
                (
                    clean_order,
                    clean_title,
                    description.strip(),
                    clean_check,
                    check_target.strip(),
                    1,
                    check_id,
                    lab_id,
                ),
            )
        conn.commit()

    set_flash(request, "success", f"Check '{clean_title}' berhasil diperbarui.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/checks/{check_id}/delete")
async def admin_delete_check(request: Request, lab_id: int, check_id: int):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"DELETE FROM lab_checks WHERE id = {PH} AND lab_id = {PH}",
                (check_id, lab_id),
            )
        conn.commit()

    set_flash(request, "success", "Check deleted.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.get("/admin/export")
async def admin_export_csv(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                """
                SELECT vr.id, v.id AS verification_id, v.score, v.total_checks,
                       u.name AS user_name, u.email AS user_email, u.challenge_code,
                       l.title AS lab_title, vr.check_order, vr.title AS check_title, vr.check_type,
                       vr.passed, vr.points, vr.http_status, vr.message,
                       v.created_at AS verified_at
                FROM verification_results vr
                JOIN verifications v ON v.id = vr.verification_id
                JOIN users u ON u.id = v.user_id
                LEFT JOIN labs l ON l.id = v.lab_id
                ORDER BY v.created_at DESC, v.id DESC, vr.check_order ASC, vr.id ASC
                """
            )
            rows = rows_to_dicts(cur.fetchall())

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "ID",
            "Verification ID",
            "Name",
            "Email",
            "Challenge Code",
            "Lab",
            "Score",
            "Total Checks",
            "Check Order",
            "Check Title",
            "Check Type",
            "Passed",
            "Points",
            "HTTP Status",
            "Message",
            "Verified At",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["verification_id"],
                csv_safe(r["user_name"]),
                csv_safe(r["user_email"]),
                csv_safe(r["challenge_code"]),
                csv_safe(r["lab_title"] or ""),
                r["score"],
                r["total_checks"],
                r["check_order"],
                csv_safe(r["check_title"]),
                csv_safe(r["check_type"]),
                "YES" if r["passed"] else "NO",
                r["points"],
                "" if r["http_status"] is None else r["http_status"],
                csv_safe(r["message"]),
                format_timestamp(r["verified_at"]),
            ]
        )

    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="gdgoc-pens-verification-report.csv"'},
    )
