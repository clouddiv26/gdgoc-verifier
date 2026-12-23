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

VALID_CHECK_TYPES = ("manual_confirm", "http_200", "cf_header", "challenge_code", "url_contains")
VALID_DIFFICULTIES = ("Beginner", "Intermediate", "Advanced")

CHECK_TYPE_LABELS = {
    "manual_confirm": "Manual Confirm",
    "http_200": "HTTP 200 OK",
    "cf_header": "Cloudflare Edge",
    "challenge_code": "Challenge Code",
    "url_contains": "URL Contains",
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
        base_un = re.sub(r"[^a-zA-Z0-9_.-]+", "", email.split("@")[0]) or "user"
        un_candidate = base_un
        counter = 1
        while True:
            cur.execute(f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH})", (un_candidate,))
            if cur.fetchone() is None:
                break
            counter += 1
            un_candidate = f"{base_un}{counter}"
        cols.append("username")
        vals.append(un_candidate)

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


def _seed_default_lab(cur) -> None:
    default_slug = "study-jam-1-build-and-ship"
    cur.execute(f"SELECT id FROM labs WHERE slug = {PH}", (default_slug,))
    existing = cur.fetchone()
    if existing is not None:
        return

    pub_val: Any = True if USE_POSTGRES else 1
    title = "Study Jam #1: Build & Ship Your First Web App"
    description = (
        "Bangun web app pertamamu, publikasikan ke internet menggunakan Cloudflare Tunnel di eepiswlan.ai.id, "
        "lalu verifikasi setiap tahap secara otomatis seperti di Google Skills."
    )

    if USE_POSTGRES:
        cur.execute(
            """
            INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (default_slug, title, description, "Beginner", 60, pub_val),
        )
        lab_id = int(cur.fetchone()["id"])
    else:
        cur.execute(
            """
            INSERT INTO labs (slug, title, description, difficulty, duration_minutes, is_published)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (default_slug, title, description, "Beginner", 60, pub_val),
        )
        lab_id = int(cur.lastrowid)

    default_steps = [
        (
            1,
            "Buat Domain Tunnel di eepiswlan",
            (
                "Buka portal **Free Tunnels** di https://free-tunnels.eepiswlan.ai.id dan daftarkan akun.\n\n"
                "1. Buat **tunnel baru** dan hubungkan ke port lokal web app kamu (misal `localhost:3000` atau `localhost:8000`).\n"
                "2. Pilih subdomain kamu (contoh: `https://namamu.eepiswlan.ai.id`).\n"
                "3. Jalankan tunnel menggunakan `cloudflared` sampai status tunnel aktif.\n"
                "4. Simpan URL tunnel tersebut pada kolom **Deployed URL** di bagian atas halaman ini, lalu klik **Check my progress**."
            ),
            "manual_confirm",
            "",
            25,
        ),
        (
            2,
            "Pastikan Web App Berjalan (HTTP 200 OK)",
            (
                "Pastikan server lokal dan tunnel kamu aktif sehingga URL publik dapat diakses dari internet.\n\n"
                "Kamu bisa mengeceknya sendiri melalui terminal:\n"
                "```\ncurl -I [https://namamu.eepiswlan.ai.id](https://namamu.eepiswlan.ai.id)\n```\n"
                "Verifier akan mengirim request HTTP ke URL yang kamu simpan dan memastikan statusnya **`200 OK`**."
            ),
            "http_200",
            "",
            25,
        ),
        (
            3,
            "Verifikasi Cloudflare Edge",
            (
                "Traffic menuju web app kamu wajib melewati jaringan **Cloudflare Edge**.\n\n"
                "Pastikan response HTTP menyertakan salah satu header berikut:\n"
                "- `cf-ray` (Ray ID dari edge Cloudflare)\n"
                "- `server: cloudflare`\n\n"
                "Jika kamu menggunakan **Free Tunnels** (`eepiswlan.ai.id`), header ini akan otomatis muncul selama hostname proxied melalui Cloudflare."
            ),
            "cf_header",
            "",
            25,
        ),
        (
            4,
            "Cocokkan Challenge Code",
            (
                "Tambahkan **Challenge Code** unik (`GDG-XXXX`) milikmu ke dalam halaman utama HTML **atau** kembalikan melalui endpoint JSON `/api/status`.\n\n"
                "Contoh endpoint `/api/status`:\n"
                "```\n{\"status\": \"ok\", \"challenge_code\": \"GDG-XXXX\"}\n```\n"
                "Klik **Check my progress** agar verifier otomatis mengecek keberadaan kode milikmu di halaman utama maupun `/api/status`."
            ),
            "challenge_code",
            "/api/status",
            25,
        ),
    ]

    for order, st_title, instructions, check_type, check_target, points in default_steps:
        cur.execute(
            f"""
            INSERT INTO lab_steps (lab_id, step_order, title, instructions, check_type, check_target, points)
            VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
            """,
            (lab_id, order, st_title, instructions, check_type, check_target, points),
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

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(create_users)
            cur.execute(create_labs)
            cur.execute(create_steps)
            cur.execute(create_progress)
            cur.execute(create_submissions)

            user_cols = _get_table_columns(cur, "users")
            _user_has_username_col = "username" in user_cols
            _user_has_full_name_col = "full_name" in user_cols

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
                SELECT id, name, email, google_id, challenge_code, deployed_url, is_admin, created_at
                FROM users
                WHERE id = {PH}
                """,
                (user_id,),
            )
            user = row_to_dict(cur.fetchone())
            if user:
                user["is_admin"] = bool(user["is_admin"])
                user["name"] = user["name"] or user["email"].split("@")[0]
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


def _upsert_step_progress(cur, user_id: int, lab_id: int, step_id: int, status: str, notes: str) -> str:
    now_dt = datetime.now(WIB).replace(tzinfo=None)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
    if USE_POSTGRES:
        cur.execute(
            """
            INSERT INTO step_progress (user_id, lab_id, step_id, status, notes, verified_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (user_id, step_id)
            DO UPDATE SET status = EXCLUDED.status, notes = EXCLUDED.notes, verified_at = EXCLUDED.verified_at
            """,
            (user_id, lab_id, step_id, status, notes, now_dt),
        )
    else:
        cur.execute(
            """
            INSERT INTO step_progress (user_id, lab_id, step_id, status, notes, verified_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (user_id, step_id)
            DO UPDATE SET status = excluded.status, notes = excluded.notes, verified_at = excluded.verified_at
            """,
            (user_id, lab_id, step_id, status, notes, now_str),
        )
    return now_str


async def run_step_check(
    *,
    deployed_url: str,
    challenge_code: str,
    check_type: str,
    check_target: str,
) -> dict[str, Any]:
    target_raw = (check_target or "").strip()
    http_status: int | None = None
    cf_detected = False
    code_matched = False

    if check_type == "manual_confirm":
        if not deployed_url:
            return {
                "status": "FAILED",
                "http_status": None,
                "cf_detected": False,
                "code_matched": False,
                "notes": "Simpan Deployed URL kamu terlebih dahulu sebelum mengonfirmasi langkah ini.",
            }
        return {
            "status": "PASSED",
            "http_status": None,
            "cf_detected": False,
            "code_matched": False,
            "notes": f"Confirmed: tunnel URL saved ({deployed_url}).",
        }

    if not deployed_url:
        return {
            "status": "FAILED",
            "http_status": None,
            "cf_detected": False,
            "code_matched": False,
            "notes": "Deployed URL belum diisi. Simpan URL kamu (mis. https://namamu.eepiswlan.ai.id) di bagian atas.",
        }

    try:
        async with httpx.AsyncClient(
            timeout=8.0,
            follow_redirects=True,
            headers={"User-Agent": "GDGoC-PENS-AutoVerifier/2.0"},
        ) as client:
            if check_type == "http_200":
                url_to_check = urljoin(deployed_url, target_raw) if target_raw.startswith("/") else deployed_url
                resp = await client.get(url_to_check)
                http_status = resp.status_code
                passed = resp.status_code == 200
                notes = (
                    f"HTTP 200 OK from {url_to_check}"
                    if passed
                    else f"Expected HTTP 200 OK, got HTTP {resp.status_code} from {url_to_check}"
                )
                return {
                    "status": "PASSED" if passed else "FAILED",
                    "http_status": http_status,
                    "cf_detected": bool(resp.headers.get("cf-ray")) or ("cloudflare" in resp.headers.get("server", "").lower()),
                    "code_matched": False,
                    "notes": notes,
                }

            if check_type == "cf_header":
                resp = await client.get(deployed_url)
                http_status = resp.status_code
                cf_ray = resp.headers.get("cf-ray", "").strip()
                server_hdr = resp.headers.get("server", "").strip()
                if cf_ray:
                    cf_detected = True
                    notes = f"Cloudflare Edge verified (cf-ray: {cf_ray})."
                elif "cloudflare" in server_hdr.lower():
                    cf_detected = True
                    notes = f"Cloudflare Edge verified (server: {server_hdr})."
                else:
                    notes = f"Header Cloudflare tidak ditemukan (server: {server_hdr or 'none'}, tidak ada cf-ray)."
                return {
                    "status": "PASSED" if cf_detected else "FAILED",
                    "http_status": http_status,
                    "cf_detected": cf_detected,
                    "code_matched": False,
                    "notes": notes,
                }

            if check_type == "challenge_code":
                resp = await client.get(deployed_url)
                http_status = resp.status_code
                cf_detected = bool(resp.headers.get("cf-ray")) or ("cloudflare" in resp.headers.get("server", "").lower())
                if challenge_code.upper() in resp.text.upper():
                    code_matched = True
                    notes = f"Challenge code {challenge_code} ditemukan di HTML utama."
                else:
                    fallback_path = target_raw if target_raw.startswith("/") else "/api/status"
                    parsed = urlparse(str(resp.url))
                    api_url = f"{parsed.scheme}://{parsed.netloc}{fallback_path}"
                    try:
                        api_resp = await client.get(api_url)
                        if api_resp.status_code == 200 and challenge_code.upper() in api_resp.text.upper():
                            code_matched = True
                            notes = f"Challenge code {challenge_code} ditemukan di {fallback_path}."
                        else:
                            notes = (
                                f"Challenge code {challenge_code} belum ditemukan di HTML utama "
                                f"maupun {fallback_path} (HTTP {api_resp.status_code})."
                            )
                    except httpx.HTTPError:
                        notes = f"Challenge code {challenge_code} belum ditemukan di HTML utama ({fallback_path} tidak terjangkau)."
                return {
                    "status": "PASSED" if code_matched else "FAILED",
                    "http_status": http_status,
                    "cf_detected": cf_detected,
                    "code_matched": code_matched,
                    "notes": notes,
                }

            if check_type == "url_contains":
                if "|" in target_raw:
                    path_part, expected_keyword = target_raw.split("|", 1)
                    path_part = path_part.strip()
                    expected_keyword = expected_keyword.strip()
                    url_to_check = urljoin(deployed_url, path_part) if path_part else deployed_url
                else:
                    expected_keyword = target_raw
                    url_to_check = deployed_url
                resp = await client.get(url_to_check)
                http_status = resp.status_code
                cf_detected = bool(resp.headers.get("cf-ray")) or ("cloudflare" in resp.headers.get("server", "").lower())
                if not expected_keyword:
                    passed = resp.status_code == 200
                    notes = f"HTTP {resp.status_code} (no keyword configured in check_target)."
                elif resp.status_code == 200 and expected_keyword.lower() in resp.text.lower():
                    passed = True
                    notes = f"Keyword '{expected_keyword}' ditemukan di {url_to_check}."
                else:
                    passed = False
                    notes = f"Keyword '{expected_keyword}' tidak ditemukan di {url_to_check} (HTTP {resp.status_code})."
                return {
                    "status": "PASSED" if passed else "FAILED",
                    "http_status": http_status,
                    "cf_detected": cf_detected,
                    "code_matched": passed,
                    "notes": notes,
                }

    except httpx.TimeoutException:
        return {
            "status": "FAILED",
            "http_status": None,
            "cf_detected": False,
            "code_matched": False,
            "notes": f"Request ke {deployed_url} timeout setelah 8 detik.",
        }
    except httpx.HTTPError as exc:
        return {
            "status": "FAILED",
            "http_status": None,
            "cf_detected": False,
            "code_matched": False,
            "notes": f"Gagal menghubungi {deployed_url}: {exc}",
        }

    return {
        "status": "FAILED",
        "http_status": http_status,
        "cf_detected": cf_detected,
        "code_matched": code_matched,
        "notes": f"Tipe verifikasi tidak dikenal: {check_type}",
    }


def _compute_lab_progress(cur, lab_id: int, user_id: int) -> dict[str, Any]:
    cur.execute(
        f"SELECT id, points FROM lab_steps WHERE lab_id = {PH} ORDER BY step_order ASC, id ASC",
        (lab_id,),
    )
    steps = rows_to_dicts(cur.fetchall())
    total_steps = len(steps)
    total_points = sum(int(s["points"] or 0) for s in steps)

    cur.execute(
        f"""
        SELECT step_id, status
        FROM step_progress
        WHERE lab_id = {PH} AND user_id = {PH}
        """,
        (lab_id, user_id),
    )
    prog_map = {int(r["step_id"]): r["status"] for r in cur.fetchall()}

    completed_count = sum(1 for s in steps if prog_map.get(int(s["id"])) == "PASSED")
    earned_points = sum(int(s["points"] or 0) for s in steps if prog_map.get(int(s["id"])) == "PASSED")
    progress_pct = round((completed_count / total_steps) * 100) if total_steps else 0
    all_passed = total_steps > 0 and completed_count == total_steps
    return {
        "total_steps": total_steps,
        "completed_count": completed_count,
        "progress_pct": progress_pct,
        "total_points": total_points,
        "earned_points": earned_points,
        "all_passed": all_passed,
    }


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
async def lab_detail(request: Request, lab_id: int, step: int | None = None):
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

            cur.execute(
                f"""
                SELECT id, lab_id, step_order, title, instructions, check_type, check_target, points
                FROM lab_steps
                WHERE lab_id = {PH}
                ORDER BY step_order ASC, id ASC
                """,
                (lab_id,),
            )
            steps = rows_to_dicts(cur.fetchall())

            cur.execute(
                f"""
                SELECT step_id, status, notes, verified_at
                FROM step_progress
                WHERE lab_id = {PH} AND user_id = {PH}
                """,
                (lab_id, user["id"]),
            )
            progress_rows = rows_to_dicts(cur.fetchall())
            progress_map = {int(r["step_id"]): r for r in progress_rows}

    for s in steps:
        p = progress_map.get(int(s["id"]))
        s["status"] = p["status"] if p else "PENDING"
        s["notes"] = p["notes"] if p else ""
        s["verified_at"] = format_timestamp(p["verified_at"]) if p else ""
        s["check_label"] = CHECK_TYPE_LABELS.get(s["check_type"], s["check_type"])

    total_steps = len(steps)
    completed_count = sum(1 for s in steps if s["status"] == "PASSED")
    total_points = sum(int(s["points"] or 0) for s in steps)
    earned_points = sum(int(s["points"] or 0) for s in steps if s["status"] == "PASSED")
    progress_pct = round((completed_count / total_steps) * 100) if total_steps else 0
    all_passed = total_steps > 0 and completed_count == total_steps

    active_step_id = None
    if step and any(int(s["id"]) == step for s in steps):
        active_step_id = step
    else:
        for s in steps:
            if s["status"] != "PASSED":
                active_step_id = int(s["id"])
                break
        if active_step_id is None and steps:
            active_step_id = int(steps[0]["id"])

    return templates.TemplateResponse(
        request=request,
        name="lab_detail.html",
        context={
            "user": user,
            "lab": lab,
            "steps": steps,
            "active_step_id": active_step_id,
            "progress": {
                "total_steps": total_steps,
                "completed_count": completed_count,
                "progress_pct": progress_pct,
                "total_points": total_points,
                "earned_points": earned_points,
                "all_passed": all_passed,
            },
            "flash": pop_flash(request),
        },
    )


@app.post("/labs/{lab_id}/steps/{step_id}/check")
async def check_lab_step(request: Request, lab_id: int, step_id: int):
    user = get_current_user(request)
    wants_json = "application/json" in request.headers.get("accept", "") or request.headers.get("x-requested-with") == "fetch"
    if not user:
        if wants_json:
            return JSONResponse({"error": "Authentication required."}, status_code=401)
        return RedirectResponse(url="/", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id, is_published FROM labs WHERE id = {PH}",
                (lab_id,),
            )
            lab = row_to_dict(cur.fetchone())
            if not lab or (not bool(lab["is_published"]) and not user["is_admin"]):
                raise HTTPException(status_code=404, detail="Lab not found.")

            cur.execute(
                f"""
                SELECT id, lab_id, step_order, title, check_type, check_target, points
                FROM lab_steps
                WHERE id = {PH} AND lab_id = {PH}
                """,
                (step_id, lab_id),
            )
            step_row = row_to_dict(cur.fetchone())
            if not step_row:
                raise HTTPException(status_code=404, detail="Lab step not found.")

    result = await run_step_check(
        deployed_url=(user.get("deployed_url") or "").strip(),
        challenge_code=user["challenge_code"],
        check_type=step_row["check_type"],
        check_target=step_row["check_target"],
    )

    cf_val: Any = result["cf_detected"] if USE_POSTGRES else int(result["cf_detected"])
    code_val: Any = result["code_matched"] if USE_POSTGRES else int(result["code_matched"])

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            verified_at = _upsert_step_progress(
                cur,
                int(user["id"]),
                lab_id,
                step_id,
                result["status"],
                result["notes"],
            )
            cur.execute(
                f"""
                INSERT INTO submissions
                    (user_id, lab_id, step_id, deployed_url, github_url, status, http_status,
                     cloudflare_detected, challenge_matched, notes)
                VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                """,
                (
                    int(user["id"]),
                    lab_id,
                    step_id,
                    user.get("deployed_url") or "",
                    "",
                    result["status"],
                    result["http_status"],
                    cf_val,
                    code_val,
                    f"[{step_row['title']}] {result['notes']}",
                ),
            )
            progress = _compute_lab_progress(cur, lab_id, int(user["id"]))
        conn.commit()

    if wants_json:
        return JSONResponse(
            {
                "step_id": step_id,
                "status": result["status"],
                "notes": result["notes"],
                "verified_at": verified_at,
                **progress,
            }
        )

    set_flash(
        request,
        "success" if result["status"] == "PASSED" else "error",
        f"Step {step_row['step_order']} ({step_row['title']}): {result['status']} — {result['notes']}",
    )
    return RedirectResponse(url=f"/labs/{lab_id}?step={step_id}", status_code=303)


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
                SELECT id, lab_id, step_order, title, instructions, check_type, check_target, points
                FROM lab_steps
                ORDER BY lab_id ASC, step_order ASC, id ASC
                """
            )
            all_steps = rows_to_dicts(cur.fetchall())

            steps_by_lab: dict[int, list[dict[str, Any]]] = {}
            for st in all_steps:
                st["check_label"] = CHECK_TYPE_LABELS.get(st["check_type"], st["check_type"])
                steps_by_lab.setdefault(int(st["lab_id"]), []).append(st)

            for lab in labs:
                lab["is_published"] = bool(lab["is_published"])
                lab["steps"] = steps_by_lab.get(int(lab["id"]), [])
                lab["total_points"] = sum(int(s["points"] or 0) for s in lab["steps"])

            published_labs = [l for l in labs if l["is_published"]]

            cur.execute("SELECT user_id, lab_id, step_id, status FROM step_progress")
            progress_rows = rows_to_dicts(cur.fetchall())
            passed_by_user_lab: dict[tuple[int, int], int] = {}
            for pr in progress_rows:
                if pr["status"] == "PASSED":
                    key = (int(pr["user_id"]), int(pr["lab_id"]))
                    passed_by_user_lab[key] = passed_by_user_lab.get(key, 0) + 1

            passed_participant_ids: set[int] = set()
            for p in participants:
                uid = int(p["id"])
                labs_done = 0
                steps_done = 0
                total_steps_all_labs = 0
                for lab in published_labs:
                    lid = int(lab["id"])
                    lab_step_count = len(lab["steps"])
                    user_done = passed_by_user_lab.get((uid, lid), 0)
                    steps_done += min(user_done, lab_step_count)
                    total_steps_all_labs += lab_step_count
                    if lab_step_count > 0 and user_done >= lab_step_count:
                        labs_done += 1
                        passed_participant_ids.add(uid)
                p["labs_done"] = labs_done
                p["total_labs"] = len(published_labs)
                p["steps_done"] = steps_done
                p["total_steps"] = total_steps_all_labs
                if labs_done > 0:
                    p["overall_status"] = "PASSED"
                elif steps_done > 0:
                    p["overall_status"] = "IN PROGRESS"
                else:
                    p["overall_status"] = "NOT STARTED"

            cur.execute(
                """
                SELECT s.id, s.deployed_url, s.status, s.http_status, s.cloudflare_detected,
                       s.challenge_matched, s.notes, s.checked_at,
                       u.name AS user_name, u.email AS user_email, u.challenge_code,
                       l.title AS lab_title, ls.title AS step_title, ls.step_order
                FROM submissions s
                JOIN users u ON u.id = s.user_id
                LEFT JOIN labs l ON l.id = s.lab_id
                LEFT JOIN lab_steps ls ON ls.id = s.step_id
                ORDER BY s.checked_at DESC, s.id DESC
                LIMIT 500
                """
            )
            history = rows_to_dicts(cur.fetchall())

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
                "total_submissions": len(history),
            },
            "db_mode": "PostgreSQL (Neon)" if USE_POSTGRES else "SQLite (local)",
            "google_oauth_enabled": GOOGLE_OAUTH_ENABLED,
            "flash": pop_flash(request),
        },
    )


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
            cur.execute(f"UPDATE submissions SET lab_id = NULL, step_id = NULL WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM step_progress WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM lab_steps WHERE lab_id = {PH}", (lab_id,))
            cur.execute(f"DELETE FROM labs WHERE id = {PH}", (lab_id,))
        conn.commit()

    set_flash(request, "success", "Lab along with its steps and progress records has been deleted.")
    return RedirectResponse(url="/admin?tab=labs", status_code=303)


@app.post("/admin/labs/{lab_id}/steps")
async def admin_create_step(
    request: Request,
    lab_id: int,
    step_order: int = Form(1),
    title: str = Form(...),
    instructions: str = Form(""),
    check_type: str = Form("manual_confirm"),
    check_target: str = Form(""),
    points: int = Form(10),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Step title is required.")
        return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)

    clean_check = check_type if check_type in VALID_CHECK_TYPES else "manual_confirm"
    clean_order = max(1, int(step_order or 1))
    clean_points = max(1, min(1000, int(points or 10)))

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"SELECT id FROM labs WHERE id = {PH}", (lab_id,))
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Lab not found.")
            cur.execute(
                f"""
                INSERT INTO lab_steps (lab_id, step_order, title, instructions, check_type, check_target, points)
                VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                """,
                (lab_id, clean_order, clean_title, instructions.strip(), clean_check, check_target.strip(), clean_points),
            )
        conn.commit()

    set_flash(request, "success", f"Step '{clean_title}' added.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/steps/{step_id}/edit")
async def admin_edit_step(
    request: Request,
    lab_id: int,
    step_id: int,
    step_order: int = Form(1),
    title: str = Form(...),
    instructions: str = Form(""),
    check_type: str = Form("manual_confirm"),
    check_target: str = Form(""),
    points: int = Form(10),
):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    clean_title = title.strip()
    if not clean_title:
        set_flash(request, "error", "Step title is required.")
        return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)

    clean_check = check_type if check_type in VALID_CHECK_TYPES else "manual_confirm"
    clean_order = max(1, int(step_order or 1))
    clean_points = max(1, min(1000, int(points or 10)))

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id FROM lab_steps WHERE id = {PH} AND lab_id = {PH}",
                (step_id, lab_id),
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Step not found.")
            cur.execute(
                f"""
                UPDATE lab_steps
                SET step_order = {PH}, title = {PH}, instructions = {PH},
                    check_type = {PH}, check_target = {PH}, points = {PH}
                WHERE id = {PH} AND lab_id = {PH}
                """,
                (
                    clean_order,
                    clean_title,
                    instructions.strip(),
                    clean_check,
                    check_target.strip(),
                    clean_points,
                    step_id,
                    lab_id,
                ),
            )
        conn.commit()

    set_flash(request, "success", f"Langkah '{clean_title}' berhasil diperbarui.")
    return RedirectResponse(url=f"/admin?tab=labs&lab_id={lab_id}", status_code=303)


@app.post("/admin/labs/{lab_id}/steps/{step_id}/delete")
async def admin_delete_step(request: Request, lab_id: int, step_id: int):
    user = get_current_user(request)
    if not user or not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(f"UPDATE submissions SET step_id = NULL WHERE step_id = {PH}", (step_id,))
            cur.execute(f"DELETE FROM step_progress WHERE step_id = {PH} AND lab_id = {PH}", (step_id, lab_id))
            cur.execute(f"DELETE FROM lab_steps WHERE id = {PH} AND lab_id = {PH}", (step_id, lab_id))
        conn.commit()

    set_flash(request, "success", "Step deleted.")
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
                SELECT s.id, u.name AS user_name, u.email AS user_email, u.challenge_code,
                       l.title AS lab_title, ls.step_order, ls.title AS step_title,
                       s.deployed_url, s.status, s.http_status, s.cloudflare_detected,
                       s.challenge_matched, s.notes, s.checked_at
                FROM submissions s
                JOIN users u ON u.id = s.user_id
                LEFT JOIN labs l ON l.id = s.lab_id
                LEFT JOIN lab_steps ls ON ls.id = s.step_id
                ORDER BY s.checked_at DESC, s.id DESC
                """
            )
            rows = rows_to_dicts(cur.fetchall())

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "ID",
            "Name",
            "Email",
            "Challenge Code",
            "Lab",
            "Step Order",
            "Step Title",
            "Deployed URL",
            "Status",
            "HTTP Status",
            "Cloudflare Edge",
            "Challenge Matched",
            "Notes",
            "Verified At",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r["id"],
                csv_safe(r["user_name"]),
                csv_safe(r["user_email"]),
                csv_safe(r["challenge_code"]),
                csv_safe(r["lab_title"] or ""),
                "" if r["step_order"] is None else r["step_order"],
                csv_safe(r["step_title"] or ""),
                csv_safe(r["deployed_url"]),
                csv_safe(r["status"]),
                "" if r["http_status"] is None else r["http_status"],
                "YES" if r["cloudflare_detected"] else "NO",
                "YES" if r["challenge_matched"] else "NO",
                csv_safe(r["notes"]),
                format_timestamp(r["checked_at"]),
            ]
        )

    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="gdgoc-pens-labs-report.csv"'},
    )
