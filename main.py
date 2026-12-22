import csv
import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import string
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None
    dict_row = None

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY", "gdgoc-pens-verifier-secret-2026")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin")
RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if RAW_DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + RAW_DATABASE_URL[len("postgres://") :]
else:
    DATABASE_URL = RAW_DATABASE_URL

USE_POSTGRES = bool(DATABASE_URL)
SQLITE_PATH = Path("/tmp/verifier.db") if os.getenv("VERCEL") else (BASE_DIR / "verifier.db")
PH = "%s" if USE_POSTGRES else "?"

_db_initialized = False


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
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


def row_to_dict(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    if isinstance(row, dict):
        return dict(row)
    return dict(row)


def rows_to_dicts(rows: list[Any]) -> list[dict[str, Any]]:
    return [row_to_dict(r) for r in rows if r is not None]


def _generate_code_value() -> str:
    alphabet = string.ascii_uppercase + string.digits
    suffix = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"GDG-{suffix}"


def generate_unique_challenge_code(cur) -> str:
    for _ in range(100):
        candidate = _generate_code_value()
        cur.execute(f"SELECT id FROM users WHERE challenge_code = {PH}", (candidate,))
        if cur.fetchone() is None:
            return candidate
    raise RuntimeError("Unable to generate unique challenge code.")


def init_db() -> None:
    global _db_initialized
    if USE_POSTGRES:
        create_users = """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                challenge_code TEXT UNIQUE NOT NULL,
                is_admin BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_submissions = """
            CREATE TABLE IF NOT EXISTS submissions (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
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
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                challenge_code TEXT UNIQUE NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        create_submissions = """
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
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
        with conn.cursor() if USE_POSTGRES else _sqlite_cursor(conn) as cur:
            cur.execute(create_users)
            cur.execute(create_submissions)

            cur.execute(
                f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH}) OR LOWER(email) = LOWER({PH})",
                (ADMIN_USERNAME, ADMIN_USERNAME),
            )
            if cur.fetchone() is None:
                admin_code = "GDG-ADMN"
                cur.execute(f"SELECT id FROM users WHERE challenge_code = {PH}", (admin_code,))
                if cur.fetchone() is not None:
                    admin_code = generate_unique_challenge_code(cur)
                is_admin_val: Any = True if USE_POSTGRES else 1
                cur.execute(
                    f"""
                    INSERT INTO users (username, email, full_name, password_hash, challenge_code, is_admin)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    """,
                    (
                        ADMIN_USERNAME,
                        ADMIN_USERNAME.lower(),
                        "Administrator",
                        hash_password(ADMIN_PASSWORD),
                        admin_code,
                        is_admin_val,
                    ),
                )
        conn.commit()
    _db_initialized = True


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
                SELECT id, username, email, full_name, challenge_code, is_admin, created_at
                FROM users
                WHERE id = {PH}
                """,
                (user_id,),
            )
            return row_to_dict(cur.fetchone())


def pop_flash(request: Request) -> dict[str, str] | None:
    return request.session.pop("flash", None)


def set_flash(request: Request, kind: str, message: str) -> None:
    request.session["flash"] = {"kind": kind, "message": message}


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


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        init_db()
    except Exception as exc:
        # Defer initialization to the first request if the DB is temporarily unreachable at boot.
        print(f"[startup] Database init deferred: {exc}")
    yield


app = FastAPI(title="GDGoC PENS Auto Verifier", lifespan=lifespan)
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


@app.get("/api/health")
async def health():
    return JSONResponse({"status": "ok", "database": "postgres" if USE_POSTGRES else "sqlite"})


@app.get("/", response_class=HTMLResponse)
async def index(request: Request, tab: str = "login"):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/admin" if user["is_admin"] else "/dashboard", status_code=303)
    active_tab = "register" if tab == "register" else "login"
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "active_tab": active_tab,
            "flash": pop_flash(request),
        },
    )


@app.post("/auth/register")
async def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(""),
):
    ensure_db_initialized()
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_full_name = full_name.strip()

    if len(clean_username) < 3:
        set_flash(request, "error", "Username must be at least 3 characters long.")
        return RedirectResponse(url="/?tab=register", status_code=303)
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        set_flash(request, "error", "Please enter a valid email address.")
        return RedirectResponse(url="/?tab=register", status_code=303)
    if len(password) < 4:
        set_flash(request, "error", "Password must be at least 4 characters long.")
        return RedirectResponse(url="/?tab=register", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"SELECT id FROM users WHERE LOWER(username) = LOWER({PH}) OR LOWER(email) = LOWER({PH})",
                (clean_username, clean_email),
            )
            if cur.fetchone() is not None:
                set_flash(request, "error", "Username or email is already registered.")
                return RedirectResponse(url="/?tab=register", status_code=303)

            challenge_code = generate_unique_challenge_code(cur)
            is_admin_val: Any = False if USE_POSTGRES else 0
            if USE_POSTGRES:
                cur.execute(
                    f"""
                    INSERT INTO users (username, email, full_name, password_hash, challenge_code, is_admin)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    RETURNING id
                    """,
                    (
                        clean_username,
                        clean_email,
                        clean_full_name or clean_username,
                        hash_password(password),
                        challenge_code,
                        is_admin_val,
                    ),
                )
                new_user = cur.fetchone()
                new_user_id = new_user["id"]
            else:
                cur.execute(
                    f"""
                    INSERT INTO users (username, email, full_name, password_hash, challenge_code, is_admin)
                    VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                    """,
                    (
                        clean_username,
                        clean_email,
                        clean_full_name or clean_username,
                        hash_password(password),
                        challenge_code,
                        is_admin_val,
                    ),
                )
                new_user_id = cur.lastrowid
        conn.commit()

    request.session.clear()
    request.session["user_id"] = new_user_id
    request.session["username"] = clean_username
    request.session["is_admin"] = False
    set_flash(request, "success", f"Welcome! Your challenge code is {challenge_code}.")
    return RedirectResponse(url="/dashboard", status_code=303)


@app.post("/auth/login")
async def login(
    request: Request,
    identifier: str = Form(""),
    username: str = Form(""),
    password: str = Form(...),
):
    ensure_db_initialized()
    login_id = (identifier or username).strip()
    if not login_id or not password:
        set_flash(request, "error", "Please enter your username/email and password.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, username, email, password_hash, is_admin
                FROM users
                WHERE LOWER(username) = LOWER({PH}) OR LOWER(email) = LOWER({PH})
                """,
                (login_id, login_id),
            )
            user = row_to_dict(cur.fetchone())

    if not user or not verify_password(password, user["password_hash"]):
        set_flash(request, "error", "Invalid username/email or password.")
        return RedirectResponse(url="/?tab=login", status_code=303)

    is_admin = bool(user["is_admin"])
    request.session.clear()
    request.session["user_id"] = user["id"]
    request.session["username"] = user["username"]
    request.session["is_admin"] = is_admin
    return RedirectResponse(url="/admin" if is_admin else "/dashboard", status_code=303)


@app.get("/auth/logout")
@app.post("/auth/logout")
async def logout(request: Request):
    request.session.clear()
    set_flash(request, "success", "You have been logged out.")
    return RedirectResponse(url="/", status_code=303)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                SELECT id, deployed_url, github_url, status, http_status,
                       cloudflare_detected, challenge_matched, notes, checked_at
                FROM submissions
                WHERE user_id = {PH}
                ORDER BY checked_at DESC, id DESC
                """,
                (user["id"],),
            )
            submissions = rows_to_dicts(cur.fetchall())

    has_passed = any(s["status"] == "PASSED" for s in submissions)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": user,
            "submissions": submissions,
            "has_passed": has_passed,
            "flash": pop_flash(request),
        },
    )


@app.post("/verify")
async def verify_submission(
    request: Request,
    deployed_url: str = Form(...),
    github_url: str = Form(""),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)

    try:
        clean_deployed_url = normalize_url(deployed_url)
        clean_github_url = normalize_url(github_url) if github_url.strip() else ""
    except ValueError as exc:
        set_flash(request, "error", str(exc))
        return RedirectResponse(url="/dashboard", status_code=303)

    challenge_code = user["challenge_code"]
    http_status: int | None = None
    http_ok = False
    cloudflare_detected = False
    challenge_matched = False
    note_parts: list[str] = []

    try:
        async with httpx.AsyncClient(
            timeout=8.0,
            follow_redirects=True,
            headers={"User-Agent": "GDGoC-PENS-AutoVerifier/1.0"},
        ) as client:
            resp = await client.get(clean_deployed_url)
            http_status = resp.status_code
            http_ok = resp.status_code == 200
            if http_ok:
                note_parts.append("HTTP 200 OK")
            else:
                note_parts.append(f"HTTP {resp.status_code} (expected 200)")

            cf_ray = resp.headers.get("cf-ray", "").strip()
            server_header = resp.headers.get("server", "").strip().lower()
            if cf_ray:
                cloudflare_detected = True
                note_parts.append(f"Cloudflare detected (cf-ray: {cf_ray})")
            elif "cloudflare" in server_header:
                cloudflare_detected = True
                note_parts.append(f"Cloudflare detected (server: {resp.headers.get('server', '')})")
            else:
                note_parts.append("Cloudflare header missing (no cf-ray or server: cloudflare)")

            if challenge_code.upper() in resp.text.upper():
                challenge_matched = True
                note_parts.append(f"Challenge code {challenge_code} found in HTML")
            else:
                parsed = urlparse(str(resp.url))
                api_status_url = f"{parsed.scheme}://{parsed.netloc}/api/status"
                try:
                    api_resp = await client.get(api_status_url)
                    if api_resp.status_code == 200 and challenge_code.upper() in api_resp.text.upper():
                        challenge_matched = True
                        note_parts.append(f"Challenge code {challenge_code} found in /api/status")
                    else:
                        note_parts.append(
                            f"Challenge code {challenge_code} not found in HTML or /api/status (HTTP {api_resp.status_code})"
                        )
                except httpx.HTTPError:
                    note_parts.append(f"Challenge code {challenge_code} not found in HTML (/api/status unreachable)")

    except httpx.TimeoutException:
        note_parts.append("Request timed out after 8 seconds")
    except httpx.HTTPError as exc:
        note_parts.append(f"Request error: {exc}")

    status = "PASSED" if (http_ok and cloudflare_detected and challenge_matched) else "FAILED"
    notes = " | ".join(note_parts)

    cf_val: Any = cloudflare_detected if USE_POSTGRES else int(cloudflare_detected)
    match_val: Any = challenge_matched if USE_POSTGRES else int(challenge_matched)

    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                f"""
                INSERT INTO submissions
                    (user_id, deployed_url, github_url, status, http_status,
                     cloudflare_detected, challenge_matched, notes)
                VALUES ({PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH}, {PH})
                """,
                (
                    user["id"],
                    clean_deployed_url,
                    clean_github_url,
                    status,
                    http_status,
                    cf_val,
                    match_val,
                    notes,
                ),
            )
        conn.commit()

    if status == "PASSED":
        set_flash(request, "success", f"PASSED — {notes}")
    else:
        set_flash(request, "error", f"FAILED — {notes}")
    return RedirectResponse(url="/dashboard", status_code=303)


def _fetch_all_submissions() -> list[dict[str, Any]]:
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            cur.execute(
                """
                SELECT s.id, s.deployed_url, s.github_url, s.status, s.http_status,
                       s.cloudflare_detected, s.challenge_matched, s.notes, s.checked_at,
                       u.id AS user_id, u.username, u.full_name, u.email, u.challenge_code
                FROM submissions s
                JOIN users u ON u.id = s.user_id
                ORDER BY s.checked_at DESC, s.id DESC
                """
            )
            return rows_to_dicts(cur.fetchall())


@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)
    if not user["is_admin"]:
        return RedirectResponse(url="/dashboard", status_code=303)

    submissions = _fetch_all_submissions()
    with get_conn() as conn:
        with get_cursor(conn) as cur:
            admin_flag: Any = False if USE_POSTGRES else 0
            cur.execute(f"SELECT COUNT(*) AS cnt FROM users WHERE is_admin = {PH}", (admin_flag,))
            row = row_to_dict(cur.fetchone())
            total_participants = int(row["cnt"]) if row else 0

    total_submissions = len(submissions)
    passed_count = sum(1 for s in submissions if s["status"] == "PASSED")
    failed_count = total_submissions - passed_count
    unique_passed = len({s["user_id"] for s in submissions if s["status"] == "PASSED"})
    pass_rate = round((passed_count / total_submissions) * 100, 1) if total_submissions else 0.0

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "user": user,
            "submissions": submissions,
            "stats": {
                "total_participants": total_participants,
                "total_submissions": total_submissions,
                "passed_count": passed_count,
                "failed_count": failed_count,
                "unique_passed": unique_passed,
                "pass_rate": pass_rate,
            },
            "db_mode": "PostgreSQL (Neon)" if USE_POSTGRES else "SQLite (local)",
            "flash": pop_flash(request),
        },
    )


@app.get("/admin/export")
async def admin_export_csv(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=303)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")

    submissions = _fetch_all_submissions()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "ID",
            "Username",
            "Full Name",
            "Email",
            "Challenge Code",
            "Deployed URL",
            "GitHub URL",
            "Status",
            "HTTP Status",
            "Cloudflare Detected",
            "Challenge Matched",
            "Notes",
            "Checked At",
        ]
    )
    for s in submissions:
        writer.writerow(
            [
                s["id"],
                csv_safe(s["username"]),
                csv_safe(s["full_name"]),
                csv_safe(s["email"]),
                csv_safe(s["challenge_code"]),
                csv_safe(s["deployed_url"]),
                csv_safe(s["github_url"]),
                csv_safe(s["status"]),
                "" if s["http_status"] is None else s["http_status"],
                "YES" if s["cloudflare_detected"] else "NO",
                "YES" if s["challenge_matched"] else "NO",
                csv_safe(s["notes"]),
                format_timestamp(s["checked_at"]),
            ]
        )

    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="gdgoc-verifier-submissions.csv"'},
    )
