from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import traceback
from datetime import date
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from wsgiref.simple_server import make_server

from license_check import LicenseError, LicenseManager, data_dir, is_online, verify_token

ROOT = Path(__file__).resolve().parent
HTML_PATH = ROOT / "static" / "erp.html"
ASSET_DIR = ROOT / "static"
MAX_BODY = 20 * 1024 * 1024
MAX_STORAGE = 250 * 1024 * 1024
SESSION_TTL = 8 * 60 * 60
ALLOWED_ASSET_TYPES = {
    "image/png", "image/jpeg", "image/webp", "image/gif", "application/pdf",
    "text/csv", "text/plain", "text/markdown", "application/json",
}
COLLECTIONS = (
    "accounts", "deals", "subs", "invoices", "payments", "expenses", "budgets",
    "funding", "campaigns", "tickets", "tasks", "roadmap", "team", "okrs",
    "compliance", "audit", "settings", "attendance", "staffexp", "payruns",
    "payslips", "taxdecl", "journal", "auditwp", "eng", "filesx", "finaccts",
    "payorders", "cashin", "finmoves", "bankstmts", "erpusers", "files", "quotes",
)
COLLECTION_MODULE = {
    "accounts": "accounts", "deals": "pipeline", "quotes": "sales", "subs": "subs",
    "invoices": "invoices", "payments": "invoices", "expenses": "finance",
    "budgets": "finance", "funding": "finance", "campaigns": "marketing",
    "tickets": "support", "tasks": "onboarding", "roadmap": "roadmap",
    "team": "team", "okrs": "team", "compliance": "compliance",
    "attendance": "people", "staffexp": "people", "payruns": "payroll",
    "payslips": "payroll", "taxdecl": "taxes", "journal": "accounting",
    "auditwp": "audit", "eng": "engineering", "settings": "settings",
    "erpusers": "settings", "finaccts": "finance", "payorders": "finance",
    "cashin": "finance", "finmoves": "finance", "bankstmts": "accounting",
}
# Modules that a license can switch on or off. Settings stay available to everyone.
LICENSABLE_MODULES = frozenset(COLLECTION_MODULE.values()) - {"settings"}
ADMIN_COLLECTIONS = {
    "expenses", "budgets", "funding", "team", "okrs", "attendance", "staffexp",
    "payruns", "payslips", "taxdecl", "journal", "auditwp", "filesx", "finaccts",
    "payorders", "cashin", "finmoves", "bankstmts", "erpusers",
}
CATALOGUE_FIELDS = {"catalog", "units", "plantypes"}
DELETE_OPTIONS = {
    "accounts", "pipeline", "finance", "people", "team", "marketing", "support",
    "roadmap", "engineering", "compliance",
}
LEVEL_SCORE = {"none": 0, "view": 1, "edit": 2, "config": 3}
SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    subscription_status TEXT NOT NULL DEFAULT 'pending',
    license_token TEXT,
    license_order_id INTEGER,
    license_order_secret TEXT,
    checkout_url TEXT,
    payment_instructions TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS records (
    tenant_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    data TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, collection, id)
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (tenant_id, email_normalized)
);
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(id),
    collection TEXT NOT NULL,
    record_id TEXT NOT NULL,
    content_type TEXT NOT NULL,
    file_name TEXT NOT NULL,
    data BLOB NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'local',
    csrf TEXT NOT NULL,
    last_seen REAL NOT NULL,
    user_id TEXT NOT NULL DEFAULT ''
);
"""
POSTGRES_SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    subscription_status TEXT NOT NULL DEFAULT 'pending',
    license_token TEXT,
    license_order_id BIGINT,
    license_order_secret TEXT,
    checkout_url TEXT,
    payment_instructions TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS license_order_id BIGINT;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS license_order_secret TEXT;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS checkout_url TEXT;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS payment_instructions TEXT;
CREATE TABLE IF NOT EXISTS records (
    tenant_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    data TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, collection, id)
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    email_normalized TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (tenant_id, email_normalized)
);
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(id),
    collection TEXT NOT NULL,
    record_id TEXT NOT NULL,
    content_type TEXT NOT NULL,
    file_name TEXT NOT NULL,
    data BYTEA NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'local',
    csrf TEXT NOT NULL,
    last_seen DOUBLE PRECISION NOT NULL,
    user_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS records_collection_updated
ON records(tenant_id, collection, updated_at);
"""


OFFLINE_PAGE = (
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    "<title>NextTransit ERP - Offline</title><style>"
    "html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;"
    "background:#0f172a;color:#e2e8f0;font-family:Segoe UI,Arial,sans-serif}"
    ".box{max-width:440px;margin:24px;padding:36px 32px;background:#1e293b;border-radius:16px;text-align:center;"
    "box-shadow:0 10px 40px rgba(0,0,0,.4)}.icon{font-size:48px;margin-bottom:8px}"
    "h1{font-size:22px;margin:0 0 12px}p{line-height:1.5;color:#cbd5e1;margin:8px 0}"
    "small{color:#94a3b8}button{margin-top:20px;padding:12px 28px;border:0;border-radius:10px;"
    "background:#3b82f6;color:#fff;font-size:15px;font-weight:600;cursor:pointer}"
    "button:disabled{opacity:.6;cursor:default}</style></head><body><div class=\"box\">"
    "<div class=\"icon\">&#128268;</div><h1>You are offline</h1>"
    "<p>NextTransit ERP needs an internet connection to work. Connect to the internet and the application "
    "will continue automatically.</p>"
    "<p><small>Vous &ecirc;tes hors ligne. NextTransit ERP n&eacute;cessite une connexion internet. "
    "Connectez-vous &agrave; internet pour continuer.</small></p>"
    "<button id=\"retry\">Retry / R&eacute;essayer</button>"
    "<p><small id=\"msg\">Waiting for connection&hellip;</small></p></div><script>"
    "var busy=false;async function check(){if(busy)return;busy=true;"
    "var b=document.getElementById('retry'),m=document.getElementById('msg');b.disabled=true;"
    "try{var r=await fetch('/offline/status',{cache:'no-store'});var d=await r.json();"
    "if(d.online){location.href='/';return}m.textContent='Still offline. Next check in a few seconds\\u2026'}"
    "catch(e){m.textContent='Still offline. Next check in a few seconds\\u2026'}"
    "b.disabled=false;busy=false}"
    "document.getElementById('retry').onclick=check;setInterval(check,4000);check();"
    "</script></body></html>"
).encode("utf-8")


class HttpError(Exception):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, exc_traceback):
        try:
            return super().__exit__(exc_type, exc_value, exc_traceback)
        finally:
            self.close()


class PostgresConnection:
    def __init__(self, pool_context):
        self.pool_context = pool_context
        self.connection = pool_context.__enter__()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, exc_traceback):
        return self.pool_context.__exit__(exc_type, exc_value, exc_traceback)

    def execute(self, query, parameters=()):
        return self.connection.execute(query.replace("?", "%s"), parameters)

    def executemany(self, query, parameters):
        return self.connection.executemany(query.replace("?", "%s"), parameters)


def json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def valid_email(value: str) -> bool:
    return len(value) <= 254 and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None


def validate_password(password: str) -> None:
    if len(password) < 12:
        raise HttpError("400 Bad Request", "Passwords must contain at least 12 characters.")
    if len(password) > 1024:
        raise HttpError("400 Bad Request", "Password is too long.")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return "scrypt$16384$8$1${}${}".format(salt.hex(), digest.hex())


def check_password(password: str, stored: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, digest_hex = stored.split("$", 5)
        if algorithm != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p),
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def default_database_path() -> Path:
    # Inside the packaged .exe the program folder is temporary or read-only, so keep
    # the database in the user's data folder (%APPDATA%\NextTransit). Running from
    # source keeps the original instance/ folder. NEXTTRANSIT_DATABASE overrides both.
    if getattr(sys, "frozen", False):
        return data_dir() / "nexttransit.sqlite3"
    return ROOT / "instance" / "nexttransit.sqlite3"


def html_escape(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


class NextTransitApp:
    def __init__(self, config: dict[str, object] | None = None):
        config = config or {}
        self.database_url = str(config.get("DATABASE_URL") or os.environ.get("DATABASE_URL") or "")
        self.pool = None
        self.saas_mode = str(config.get(
            "SAAS_MODE", os.environ.get("NEXTTRANSIT_SAAS_MODE", "0")
        )).lower() in {"1", "true", "yes"}
        self.license_required = str(config.get(
            "LICENSE_REQUIRED", os.environ.get("NEXTTRANSIT_LICENSE_REQUIRED", "0")
        )).lower() in {"1", "true", "yes"}
        self.secure_cookie = bool(config.get(
            "SECURE_COOKIE", os.environ.get("NEXTTRANSIT_SECURE_COOKIE") == "1"
        ))
        if self.database_url:
            try:
                import psycopg
                from psycopg.rows import dict_row
                from psycopg_pool import ConnectionPool
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL requires psycopg and psycopg-pool; install requirements-cloud.txt."
                ) from exc
            self.pool = ConnectionPool(
                self.database_url,
                min_size=1,
                max_size=int(os.environ.get("NEXTTRANSIT_DB_POOL_MAX", "5")),
                kwargs={"row_factory": dict_row},
                open=False,
            )
            self.pool.open(wait=True)
            self.db_integrity_errors = (sqlite3.IntegrityError, psycopg.IntegrityError)
            with self.connect() as db:
                for statement in POSTGRES_SCHEMA.split(";"):
                    if statement.strip():
                        db.execute(statement)
                db.execute(
                    "INSERT INTO organizations(id,name,slug,subscription_status) "
                    "VALUES('local','NextTransit ERP','local','active') ON CONFLICT(id) DO NOTHING"
                )
        else:
            self.database = Path(
                str(config.get("DATABASE") or os.environ.get(
                    "NEXTTRANSIT_DATABASE", default_database_path()
                ))
            )
            self.database.parent.mkdir(parents=True, exist_ok=True)
            self.db_integrity_errors = (sqlite3.IntegrityError,)
            with self.connect() as db:
                db.executescript(SCHEMA)
                self.migrate_sqlite(db)
        self.license = LicenseManager(config.get("LICENSE_DIR"))
        if not HTML_PATH.is_file():
            raise FileNotFoundError("The original ERP interface is missing: {}".format(HTML_PATH))

    def connect(self):
        if self.pool:
            return PostgresConnection(self.pool.connection())
        db = sqlite3.connect(self.database, timeout=10, factory=ClosingConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @staticmethod
    def migrate_sqlite(db: sqlite3.Connection) -> None:
        legacy = {}
        for table in ("records", "users", "assets"):
            legacy[table] = {
                row["name"] for row in db.execute("PRAGMA table_info({})".format(table))
            }
        org_columns = {row["name"] for row in db.execute("PRAGMA table_info(organizations)")}
        for column, definition in (
            ("license_order_id", "INTEGER"),
            ("license_order_secret", "TEXT"),
            ("checkout_url", "TEXT"),
            ("payment_instructions", "TEXT"),
        ):
            if column not in org_columns:
                db.execute("ALTER TABLE organizations ADD COLUMN {} {}".format(column, definition))
        if all("tenant_id" in columns for columns in legacy.values()):
            db.execute(
                "INSERT OR IGNORE INTO organizations(id,name,slug,subscription_status) "
                "VALUES('local','NextTransit ERP','local','active')"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS records_collection_updated "
                "ON records(tenant_id,collection,updated_at)"
            )
            return

        db.execute("PRAGMA foreign_keys = OFF")
        db.execute("BEGIN")
        try:
            if "tenant_id" not in legacy["records"]:
                db.execute("DROP INDEX IF EXISTS records_collection_updated")
                db.execute("ALTER TABLE records RENAME TO records_legacy")
                db.execute(
                    """CREATE TABLE records (
                        tenant_id TEXT NOT NULL, collection TEXT NOT NULL,
                        id TEXT NOT NULL, data TEXT NOT NULL,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (tenant_id, collection, id))"""
                )
                db.execute(
                    "INSERT INTO records(tenant_id,collection,id,data,updated_at) "
                    "SELECT 'local',collection,id,data,updated_at FROM records_legacy"
                )
                db.execute("DROP TABLE records_legacy")
            if "tenant_id" not in legacy["users"]:
                db.execute("ALTER TABLE assets RENAME TO assets_legacy")
                db.execute("ALTER TABLE users RENAME TO users_legacy")
                db.execute(
                    """CREATE TABLE users (
                        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
                        email TEXT NOT NULL, email_normalized TEXT NOT NULL,
                        password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE (tenant_id, email_normalized))"""
                )
                db.execute(
                    "INSERT INTO users(id,tenant_id,name,email,email_normalized,password_hash,"
                    "is_admin,is_active,created_at) "
                    "SELECT id,'local',name,email,email_normalized,password_hash,is_admin,is_active,created_at "
                    "FROM users_legacy"
                )
                db.execute(
                    """CREATE TABLE assets (
                        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                        owner_id TEXT NOT NULL REFERENCES users(id), collection TEXT NOT NULL,
                        record_id TEXT NOT NULL, content_type TEXT NOT NULL,
                        file_name TEXT NOT NULL, data BLOB NOT NULL,
                        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""
                )
                db.execute(
                    "INSERT INTO assets(id,tenant_id,owner_id,collection,record_id,content_type,"
                    "file_name,data,created_at) "
                    "SELECT id,'local',owner_id,collection,record_id,content_type,file_name,data,created_at "
                    "FROM assets_legacy"
                )
                db.execute("DROP TABLE assets_legacy")
                db.execute("DROP TABLE users_legacy")
            elif "tenant_id" not in legacy["assets"]:
                db.execute("ALTER TABLE assets ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'local'")
            db.execute(
                "INSERT OR IGNORE INTO organizations(id,name,slug,subscription_status) "
                "VALUES('local','NextTransit ERP','local','active')"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS records_collection_updated "
                "ON records(tenant_id,collection,updated_at)"
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.execute("PRAGMA foreign_keys = ON")

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = unquote(urlsplit(environ.get("PATH_INFO", "/")).path)
        sid, session, is_new = self.session_for(environ)
        environ["nt.session"] = session
        environ["nt.sid"] = sid

        try:
            if self.license_required and not self.saas_mode:
                if path == "/offline/status":
                    return self.respond(
                        start_response, "200 OK", json_bytes({"online": is_online(force=True)}),
                        sid, is_new, "application/json; charset=utf-8",
                    )
                if not is_online():
                    if path.startswith("/api/"):
                        return self.respond(
                            start_response, "503 Service Unavailable",
                            json_bytes({"error": "No internet connection.", "offline": True}),
                            sid, is_new, "application/json; charset=utf-8",
                        )
                    return self.respond(start_response, "503 Service Unavailable", OFFLINE_PAGE, sid, is_new)
                if path == "/offline":
                    return self.redirect(start_response, "/", sid, is_new)
            if self.saas_mode and path == "/signup":
                return self.signup_route(environ, start_response, session, sid, is_new, method)
            if self.saas_mode and path in {"/billing", "/billing/order", "/billing/status"}:
                return self.billing_route(environ, start_response, path, method, session, sid, is_new)
            if path in ("/activate", "/activate/order", "/activate/status", "/activate/cancel"):
                return self.activate_route(environ, start_response, session, sid, is_new, method, path)
            if self.license_required and not self.saas_mode and not path.startswith("/static/") and not self.license.valid():
                if path.startswith("/api/"):
                    return self.respond(
                        start_response, "402 Payment Required",
                        json_bytes({"error": self.license.error, "activation": "/activate"}),
                        sid, is_new, "application/json; charset=utf-8",
                    )
                return self.redirect(start_response, "/activate", sid, is_new)
            if path.startswith("/static/"):
                return self.static_response(start_response, path, sid, is_new, environ)
            if path.startswith("/_blob/"):
                return self.blob_route(environ, start_response, path, sid, is_new, session)
            if path == "/setup":
                if self.saas_mode:
                    return self.redirect(start_response, "/signup", sid, is_new)
                return self.setup_route(environ, start_response, session, sid, is_new, method)
            if path == "/login":
                return self.login_route(environ, start_response, session, sid, is_new, method)
            if path == "/logout":
                return self.logout_route(environ, start_response, session, sid, method)
            if path == "/":
                user = self.user_for(session)
                if not user:
                    if self.saas_mode:
                        return self.redirect(start_response, "/signup" if self.organization_count() == 0 else "/login", sid, is_new)
                    return self.redirect(start_response, "/setup" if self.user_count() == 0 else "/login", sid, is_new)
                if self.saas_mode and not self.tenant_license(user["tenant_id"]):
                    return self.redirect(start_response, "/billing", sid, is_new)
                return self.erp_response(start_response, sid, is_new)
            if path.startswith("/api/"):
                return self.api_route(environ, start_response, path, method, session, sid, is_new)
            return self.respond(start_response, "404 Not Found", b"Not found", sid, is_new)
        except HttpError as error:
            if path.startswith("/api/") or path == "/billing/status":
                return self.respond(start_response, error.status, json_bytes({"error": str(error)}), sid, is_new, "application/json; charset=utf-8")
            return self.respond(start_response, error.status, self.auth_page("Request failed", str(error), session), sid, is_new)
        except Exception:
            environ.get("wsgi.errors", None) and environ["wsgi.errors"].write(traceback.format_exc())
            if path.startswith("/api/"):
                return self.respond(start_response, "500 Internal Server Error", json_bytes({"error": "Internal server error."}), sid, is_new, "application/json; charset=utf-8")
            return self.respond(start_response, "500 Internal Server Error", b"Internal server error.", sid, is_new)

    def session_for(self, environ):
        cookie = SimpleCookie()
        cookie.load(environ.get("HTTP_COOKIE", ""))
        item = cookie.get("nexttransit_session")
        sid = item.value if item else ""
        now = time.time()
        with self.connect() as db:
            row = db.execute(
                "SELECT id,tenant_id,csrf,last_seen,user_id FROM sessions WHERE id=?",
                (sid,),
            ).fetchone() if sid else None
            if row and now - float(row["last_seen"]) <= SESSION_TTL:
                session = dict(row)
                session["last_seen"] = now
                db.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
                return sid, session, False
            if sid:
                db.execute("DELETE FROM sessions WHERE id=?", (sid,))
        sid = secrets.token_urlsafe(32)
        session = self.new_session(sid, now)
        self.save_session(session)
        return sid, session, True

    @staticmethod
    def new_session(sid, now=None, user_id="", tenant_id="local"):
        session = {
            "id": sid, "csrf": secrets.token_urlsafe(32),
            "last_seen": now if now is not None else time.time(),
            "user_id": user_id, "tenant_id": tenant_id,
        }
        return session

    def save_session(self, session):
        with self.connect() as db:
            db.execute(
                "INSERT INTO sessions(id,tenant_id,csrf,last_seen,user_id) VALUES(?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET tenant_id=excluded.tenant_id,csrf=excluded.csrf,"
                "last_seen=excluded.last_seen,user_id=excluded.user_id",
                (session["id"], session["tenant_id"], session["csrf"], session["last_seen"], session["user_id"]),
            )

    def delete_session(self, sid):
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def user_count(self) -> int:
        with self.connect() as db:
            return int(db.execute(
                "SELECT COUNT(*) AS count FROM users WHERE tenant_id='local'"
            ).fetchone()["count"])

    def organization_count(self) -> int:
        with self.connect() as db:
            return int(db.execute("SELECT COUNT(*) AS count FROM organizations WHERE id <> 'local'").fetchone()["count"])

    def user_for(self, session):
        user_id = str(session.get("user_id") or "")
        if not user_id:
            return None
        with self.connect() as db:
            row = db.execute(
                "SELECT id, tenant_id, name, email, is_admin, is_active FROM users "
                "WHERE id = ? AND tenant_id = ?",
                (user_id, str(session.get("tenant_id") or "local")),
            ).fetchone()
        if not row or not row["is_active"]:
            session["user_id"] = ""
            self.save_session(session)
            return None
        user = dict(row)
        user["_profile"] = self.profile_for(user["id"], user["tenant_id"])
        if user["is_admin"] and not self.profile_is_live_admin(user["_profile"]):
            user["is_admin"] = 0
        return user

    def respond(self, start_response, status, body, sid, is_new, content_type="text/html; charset=utf-8", extra_headers=None):
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "same-origin"),
            ("Cache-Control", "no-store"),
        ]
        if is_new:
            headers.append(("Set-Cookie", self.cookie_header(sid, secure=self.secure_cookie)))
        if extra_headers:
            headers.extend(extra_headers)
        start_response(status, headers)
        return [body]

    @staticmethod
    def cookie_header(sid: str, expired: bool = False, secure: bool = False) -> str:
        if expired:
            return "nexttransit_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + ("; Secure" if secure else "")
        return "nexttransit_session={}; Path=/; HttpOnly; SameSite=Lax{}".format(
            sid, "; Secure" if secure else ""
        )

    def redirect(self, start_response, location, sid, is_new, cookie_expire=False):
        headers = [("Location", location), ("Content-Length", "0"), ("Cache-Control", "no-store")]
        if is_new:
            headers.append(("Set-Cookie", self.cookie_header(sid, secure=self.secure_cookie)))
        if cookie_expire:
            headers.append(("Set-Cookie", self.cookie_header("", expired=True, secure=self.secure_cookie)))
        start_response("303 See Other", headers)
        return [b""]

    def static_response(self, start_response, path, sid, is_new, environ):
        name = path.removeprefix("/static/") if hasattr(path, "removeprefix") else path[len("/static/"):]
        if name not in {"style.css", "platform-adapter.js"}:
            return self.respond(start_response, "404 Not Found", b"Not found", sid, is_new)
        target = ASSET_DIR / name
        if not target.is_file():
            return self.respond(start_response, "404 Not Found", b"Not found", sid, is_new)
        content_type = "text/css; charset=utf-8" if name.endswith(".css") else "application/javascript; charset=utf-8"
        return self.respond(start_response, "200 OK", target.read_bytes(), sid, is_new, content_type)

    def erp_response(self, start_response, sid, is_new):
        content = HTML_PATH.read_text(encoding="utf-8")
        marker = "<script>(function(){'use strict';"
        if marker not in content:
            raise RuntimeError("Could not locate the original ERP application script.")
        content = content.replace(
            marker,
            '<script src="/static/platform-adapter.js"></script>\n' + marker,
            1,
        )
        return self.respond(start_response, "200 OK", content.encode("utf-8"), sid, is_new)

    def csrf_ok(self, environ, session, form=None) -> bool:
        supplied = environ.get("HTTP_X_CSRF_TOKEN", "")
        if form is not None:
            supplied = str(form.get("_csrf_token", supplied))
        expected = str(session.get("csrf") or "")
        return bool(supplied and expected and hmac.compare_digest(supplied, expected))

    def read_body(self, environ, session, form=False):
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError:
            raise HttpError("400 Bad Request", "Invalid request length.")
        if length < 0 or length > MAX_BODY:
            raise HttpError("413 Payload Too Large", "Request body is too large.")
        raw = environ["wsgi.input"].read(length)
        content_type = environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower()
        if form or content_type == "application/x-www-form-urlencoded":
            try:
                decoded = raw.decode("utf-8", "strict")
            except UnicodeDecodeError as exc:
                raise HttpError("400 Bad Request", "Form data must be UTF-8 encoded.") from exc
            values = parse_qs(decoded, keep_blank_values=True)
            data = {key: items[-1] for key, items in values.items()}
            if not self.csrf_ok(environ, session, data):
                raise HttpError("400 Bad Request", "Form expired or invalid. Reload the page and try again.")
            return data
        if not self.csrf_ok(environ, session):
            raise HttpError("403 Forbidden", "Your session token is invalid. Reload the page and try again.")
        try:
            value = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HttpError("400 Bad Request", "Request must contain valid JSON.")
        if not isinstance(value, dict):
            raise HttpError("400 Bad Request", "Request data must be a JSON object.")
        return value

    def setup_route(self, environ, start_response, session, sid, is_new, method):
        if self.user_count():
            return self.redirect(start_response, "/login", sid, is_new)
        if method == "POST":
            form = self.read_body(environ, session, form=True)
            name = form.get("name", "").strip()
            email = form.get("email", "").strip().lower()
            password = form.get("password", "")
            self.create_account(name, email, password, "admin", "admin", {"status": "active"})
            session["user_id"] = self.find_user_id(email, "local")
            session["csrf"] = secrets.token_urlsafe(32)
            self.save_session(session)
            return self.redirect(start_response, "/", sid, False)
        return self.respond(start_response, "200 OK", self.auth_page("Create administrator", "Set up the first administrator account to begin.", session, setup=True), sid, is_new)

    def login_route(self, environ, start_response, session, sid, is_new, method):
        if self.saas_mode and self.organization_count() == 0:
            return self.redirect(start_response, "/signup", sid, is_new)
        if not self.saas_mode and self.user_count() == 0:
            return self.redirect(start_response, "/setup", sid, is_new)
        if method == "POST":
            form = self.read_body(environ, session, form=True)
            email = form.get("email", "").strip().lower()
            password = form.get("password", "")
            tenant_id = "local"
            if self.saas_mode:
                slug = form.get("organization", "").strip().lower()
                with self.connect() as db:
                    organization = db.execute(
                        "SELECT id FROM organizations WHERE slug=? AND id<>'local'",
                        (slug,),
                    ).fetchone()
                tenant_id = organization["id"] if organization else ""
            with self.connect() as db:
                user = db.execute(
                    "SELECT * FROM users WHERE tenant_id=? AND email_normalized = ?",
                    (tenant_id, email),
                ).fetchone()
            if not user or not user["is_active"] or not check_password(password, user["password_hash"]):
                return self.respond(start_response, "401 Unauthorized", self.auth_page("Sign in", "Email, organization, or password is incorrect.", session, error=True), sid, is_new)
            self.delete_session(sid)
            sid = secrets.token_urlsafe(32)
            session = self.new_session(sid, user_id=user["id"], tenant_id=user["tenant_id"])
            self.save_session(session)
            return self.redirect(start_response, "/", sid, True)
        if self.user_for(session):
            return self.redirect(start_response, "/", sid, is_new)
        return self.respond(start_response, "200 OK", self.auth_page("Sign in", "Sign in to your NextTransit ERP account.", session), sid, is_new)

    def signup_route(self, environ, start_response, session, sid, is_new, method):
        if self.user_for(session):
            return self.redirect(start_response, "/", sid, is_new)
        if method == "POST":
            form = self.read_body(environ, session, form=True)
            try:
                tenant_id = self.create_saas_organization(
                    form.get("organization_name", "").strip(),
                    form.get("organization_slug", "").strip().lower(),
                    form.get("name", "").strip(),
                    form.get("email", "").strip().lower(),
                    form.get("password", ""),
                )
            except HttpError as error:
                return self.respond(
                    start_response, error.status,
                    self.signup_page(session, str(error)), sid, is_new,
                )
            with self.connect() as db:
                row = db.execute(
                    "SELECT id FROM users WHERE tenant_id=? AND email_normalized=?",
                    (tenant_id, form.get("email", "").strip().lower()),
                ).fetchone()
            self.delete_session(sid)
            sid = secrets.token_urlsafe(32)
            session = self.new_session(sid, user_id=row["id"], tenant_id=tenant_id)
            self.save_session(session)
            return self.redirect(start_response, "/billing", sid, True)
        if method != "GET":
            raise HttpError("405 Method Not Allowed", "Use GET or POST.")
        return self.respond(start_response, "200 OK", self.signup_page(session), sid, is_new)

    def create_saas_organization(self, organization_name, slug, name, email, password):
        if not 2 <= len(organization_name) <= 120:
            raise HttpError("400 Bad Request", "Organization name must contain 2 to 120 characters.")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,38}[a-z0-9]", slug):
            raise HttpError("400 Bad Request", "Choose a 3 to 40 character organization address using lowercase letters, numbers, and hyphens.")
        if not name or len(name) > 120:
            raise HttpError("400 Bad Request", "Enter your name using 1 to 120 characters.")
        if not valid_email(email):
            raise HttpError("400 Bad Request", "Enter a valid email address.")
        validate_password(password)
        tenant_id = secrets.token_urlsafe(18)
        user_id = secrets.token_urlsafe(18)
        profile = {
            "status": "active", "name": name, "email": email,
            "platformId": user_id, "role": "admin", "levels": {}, "opts": [],
        }
        try:
            with self.connect() as db:
                db.execute(
                    "INSERT INTO organizations(id,name,slug,subscription_status) VALUES(?,?,?,'pending')",
                    (tenant_id, organization_name, slug),
                )
                db.execute(
                    "INSERT INTO users(id,tenant_id,name,email,email_normalized,password_hash,is_admin,is_active) "
                    "VALUES(?,?,?,?,?,?,1,1)",
                    (user_id, tenant_id, name, email, email, hash_password(password)),
                )
                db.execute(
                    "INSERT INTO records(tenant_id,collection,id,data) VALUES(?,'erpusers','admin',?)",
                    (tenant_id, json.dumps(profile, ensure_ascii=False)),
                )
        except self.db_integrity_errors as exc:
            raise HttpError("409 Conflict", "That organization address or account already exists.") from exc
        return tenant_id

    def signup_page(self, session, error=""):
        csrf = html_escape(session.get("csrf", ""))
        error_box = '<p class="error">{}</p>'.format(html_escape(error)) if error else ""
        document = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>Create organization · NextTransit ERP</title><link rel="stylesheet" href="/static/style.css">'
            '</head><body><main class="auth-shell"><section class="auth-card">'
            '<div class="brand"><div class="brand-mark">NT</div><div><strong>NextTransit</strong><span>ERP</span></div></div>'
            '<h1>Start your organization</h1><p class="intro">Create your organization and administrator account. Choose a subscription plan to activate the ERP.</p>'
            '{error_box}<form method="post" action="/signup">'
            '<label>Organization name<input name="organization_name" required maxlength="120"></label>'
            '<label>Organization address<input name="organization_slug" required minlength="3" maxlength="40" pattern="[a-z0-9][a-z0-9-]*"></label>'
            '<label>Your name<input name="name" autocomplete="name" required maxlength="120"></label>'
            '<label>Email<input type="email" name="email" autocomplete="email" required maxlength="254"></label>'
            '<label>Password<input type="password" name="password" autocomplete="new-password" required minlength="12" maxlength="1024"></label>'
            '<input type="hidden" name="_csrf_token" value="{csrf}"><button type="submit">Create organization</button></form>'
            '<p class="footnote">Already have an account? <a href="/login">Sign in</a></p>'
            '</section></main></body></html>'
        ).format(error_box=error_box, csrf=csrf)
        return document.encode("utf-8")

    def billing_route(self, environ, start_response, path, method, session, sid, is_new):
        user = self.user_for(session)
        if not user:
            return self.redirect(start_response, "/signup" if self.organization_count() == 0 else "/login", sid, is_new)
        self.require_admin(user)
        tenant_id = user["tenant_id"]
        if path == "/billing/status":
            if method != "POST":
                raise HttpError("405 Method Not Allowed", "Use POST.")
            self.read_body(environ, session)
            return self.billing_status(start_response, tenant_id, sid, is_new)
        if path == "/billing/order":
            if method != "POST":
                raise HttpError("405 Method Not Allowed", "Use POST.")
            form = self.read_body(environ, session, form=True)
            plan_id = str(form.get("plan", ""))
            if not plan_id:
                raise HttpError("400 Bad Request", "Choose a subscription plan.")
            with self.connect() as db:
                organization = db.execute(
                    "SELECT name,license_order_id FROM organizations WHERE id=?",
                    (tenant_id,),
                ).fetchone()
            if organization["license_order_id"]:
                raise HttpError("409 Conflict", "A payment order is already being processed. Refresh this page to check its status.")
            try:
                order = self.license.create_tenant_order(
                    organization["name"], user["email"], plan_id, tenant_id,
                )
            except LicenseError as error:
                plans, plan_error = self.billing_plans()
                return self.respond(
                    start_response, "503 Service Unavailable",
                    self.billing_page(session, plans, error=str(error), plan_error=plan_error),
                    sid, is_new,
                )
            with self.connect() as db:
                saved = db.execute(
                    "UPDATE organizations SET subscription_status='pending',license_order_id=?,"
                    "license_order_secret=?,checkout_url=?,payment_instructions=? "
                    "WHERE id=? AND license_order_id IS NULL",
                    (
                        int(order["order_id"]), str(order["secret"]),
                        str(order.get("checkout_url") or ""),
                        str(order.get("payment_instructions") or ""), tenant_id,
                    ),
                ).rowcount
            if not saved:
                raise HttpError("409 Conflict", "A payment order was started concurrently. Refresh the billing page.")
            return self.redirect(start_response, "/billing", sid, is_new)
        if method != "GET":
            raise HttpError("405 Method Not Allowed", "Use GET.")
        license_info = self.tenant_license(tenant_id)
        if license_info:
            return self.redirect(start_response, "/", sid, is_new)
        plans, plan_error = self.billing_plans()
        with self.connect() as db:
            organization = db.execute(
                "SELECT license_order_id,checkout_url,payment_instructions,subscription_status FROM organizations WHERE id=?",
                (tenant_id,),
            ).fetchone()
        pending_order = dict(organization) if organization["license_order_id"] else None
        return self.respond(
            start_response, "200 OK",
            self.billing_page(session, plans, pending_order, plan_error=plan_error),
            sid, is_new,
        )

    def billing_plans(self):
        try:
            return self.license.fetch_plans(), ""
        except LicenseError as error:
            return [], str(error)

    def billing_status(self, start_response, tenant_id, sid, is_new):
        with self.connect() as db:
            organization = db.execute(
                "SELECT license_order_id,license_order_secret FROM organizations WHERE id=?",
                (tenant_id,),
            ).fetchone()
        if not organization or not organization["license_order_id"]:
            active = bool(self.tenant_license(tenant_id))
            return self.respond(
                start_response, "200 OK",
                json_bytes({"status": "approved" if active else "none", "active": active}),
                sid, is_new, "application/json; charset=utf-8",
            )
        try:
            status = self.license.check_tenant_order(
                organization["license_order_id"], organization["license_order_secret"],
            )
        except LicenseError as error:
            raise HttpError("503 Service Unavailable", str(error)) from error
        state = str(status.get("status", ""))
        if state == "approved":
            token = str(status.get("license") or "")
            try:
                verify_token(token, tenant_id=tenant_id)
            except LicenseError as error:
                raise HttpError("502 Bad Gateway", "The payment service returned an invalid organization license.") from error
            with self.connect() as db:
                db.execute(
                    "UPDATE organizations SET license_token=?,subscription_status='active',"
                    "license_order_id=NULL,license_order_secret=NULL,checkout_url=NULL,"
                    "payment_instructions=NULL WHERE id=?",
                    (token, tenant_id),
                )
        elif state in {"failed", "rejected"}:
            with self.connect() as db:
                db.execute(
                    "UPDATE organizations SET subscription_status='pending',"
                    "license_order_id=NULL,license_order_secret=NULL,checkout_url=NULL,"
                    "payment_instructions=NULL WHERE id=?",
                    (tenant_id,),
                )
        return self.respond(
            start_response, "200 OK",
            json_bytes({"status": state, "active": state == "approved"}),
            sid, is_new, "application/json; charset=utf-8",
        )

    def tenant_license(self, tenant_id):
        with self.connect() as db:
            row = db.execute(
                "SELECT subscription_status,license_token FROM organizations WHERE id=?",
                (tenant_id,),
            ).fetchone()
        if not row or row["subscription_status"] != "active" or not row["license_token"]:
            return None
        try:
            return verify_token(row["license_token"], tenant_id=tenant_id)
        except LicenseError:
            return None

    def billing_page(self, session, plans, pending_order=None, error="", plan_error=""):
        csrf = html_escape(session.get("csrf", ""))
        error_text = error or plan_error
        error_box = '<p class="error">{}</p>'.format(html_escape(error_text)) if error_text else ""
        if pending_order:
            checkout_url = str(pending_order.get("checkout_url") or "")
            order_reference = html_escape(pending_order.get("license_order_id", ""))
            checkout = (
                '<p><a class="button" href="{}" rel="noopener noreferrer">Continue to secure payment</a></p>'.format(
                    html_escape(checkout_url)
                ) if checkout_url else
                '<p>{}</p>'.format(html_escape(pending_order.get("payment_instructions") or "Contact the vendor for payment instructions."))
            )
            content = (
                '<h1>Complete your subscription</h1><p class="intro">Your order is pending. This page will update after payment is confirmed.</p>'
                '<p>Order reference: NT-{order_reference}</p>{checkout}<p id="payment-status" role="status">Waiting for payment confirmation…</p>'
                '<form method="post" action="/logout"><input type="hidden" name="_csrf_token" value="{csrf}"><button class="secondary" type="submit">Sign out</button></form>'
                '<script>(function(){{const status=document.getElementById("payment-status");async function check(){{try{{const r=await fetch("/billing/status",{{method:"POST",headers:{{"Content-Type":"application/json","X-CSRF-Token":"{csrf}"}},body:"{{}}"}});if(!r.ok)throw new Error("Status check failed.");const d=await r.json();if(d.active){{location.href="/";return}}if(["failed","rejected","none"].includes(d.status)){{location.reload();return}}}}catch(e){{status.textContent="Unable to check payment status. Retrying…"}}setTimeout(check,8000)}}setTimeout(check,4000)}})();</script>'
            ).format(checkout=checkout, csrf=csrf, order_reference=order_reference)
        else:
            options = []
            for plan in plans:
                plan_id = html_escape(plan.get("id", ""))
                name = html_escape(plan.get("name", "Subscription"))
                price = html_escape(plan.get("price_dzd", ""))
                days = html_escape(plan.get("days", ""))
                options.append(
                    '<label class="plan-option"><input type="radio" name="plan" value="{}" required>'
                    '<strong>{}</strong><span>{} DZD · {} days</span></label>'.format(
                        plan_id, name, price, days,
                    )
                )
            plan_content = "".join(options) if options else '<p class="error">Subscription plans are currently unavailable.</p>'
            disabled = " disabled" if not plans else ""
            content = (
                '<h1>Choose a subscription</h1><p class="intro">Activate your organization to access the ERP and its licensed modules.</p>'
                '<form method="post" action="/billing/order">{plan_content}'
                '<input type="hidden" name="_csrf_token" value="{csrf}">'
                '<button type="submit"{disabled}>Continue to payment</button></form>'
                '<form method="post" action="/logout"><input type="hidden" name="_csrf_token" value="{csrf}"><button class="secondary" type="submit">Sign out</button></form>'
            ).format(plan_content=plan_content, csrf=csrf, disabled=disabled)
        document = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>Subscription · NextTransit ERP</title><link rel="stylesheet" href="/static/style.css">'
            '</head><body><main class="auth-shell"><section class="auth-card">'
            '<div class="brand"><div class="brand-mark">NT</div><div><strong>NextTransit</strong><span>ERP</span></div></div>'
            '{error_box}{content}</section></main></body></html>'
        ).format(error_box=error_box, content=content)
        return document.encode("utf-8")

    def logout_route(self, environ, start_response, session, sid, method):
        if method != "POST":
            return self.redirect(start_response, "/login", sid, False)
        self.read_body(environ, session)
        self.delete_session(sid)
        new_sid = secrets.token_urlsafe(32)
        new_session = self.new_session(new_sid)
        self.save_session(new_session)
        return self.respond(
            start_response, "200 OK", json_bytes({"ok": True}),
            new_sid, False, "application/json; charset=utf-8",
            [("Set-Cookie", self.cookie_header(new_sid, secure=self.secure_cookie))],
        )

    def auth_page(self, title, description, session, setup=False, error=False):
        csrf = html_escape(session.get("csrf", ""))
        heading = "Create your administrator account" if setup else "Welcome back"
        fields = (
            '<label>Full name<input name="name" autocomplete="name" required maxlength="120"></label>'
            if setup else ""
        )
        if self.saas_mode and not setup:
            fields += '<label>Organization address<input name="organization" autocomplete="organization" required maxlength="40" pattern="[a-z0-9][a-z0-9-]*"></label>'
        error_box = '<p class="error">{}</p>'.format(html_escape(description)) if error else ""
        action = "/setup" if setup else "/login"
        form = (
            '<form method="post" action="{action}">{fields}'
            '<label>Email<input type="email" name="email" autocomplete="email" required maxlength="254"></label>'
            '<label>Password<input type="password" name="password" autocomplete="{autocomplete}" required maxlength="1024"></label>'
            '<input type="hidden" name="_csrf_token" value="{csrf}">'
            '<button type="submit">{button}</button></form>'
            ).format(
                action=html_escape(action),
                fields=fields,
                autocomplete="new-password" if setup else "current-password",
                csrf=csrf,
                button="Create account" if setup else "Sign in",
            )
        document = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>{title} · NextTransit ERP</title><link rel="stylesheet" href="/static/style.css">'
            '</head><body><main class="auth-shell"><section class="auth-card">'
            '<div class="brand"><div class="brand-mark">NT</div><div><strong>NextTransit</strong><span>ERP</span></div></div>'
            '<h1>{heading}</h1><p class="intro">{description}</p>{error_box}'
            '{form}'
            '<p class="footnote">{footnote}</p></section></main></body></html>'
        ).format(
            title=html_escape(title),
            heading=html_escape(heading),
            description=html_escape(description if not error else "Enter your account credentials."),
            error_box=error_box,
            form=form,
            footnote="The original ERP interface is retained after sign-in."
            if setup else (
                'New to NextTransit? <a href="/signup">Create an organization</a>.'
                if self.saas_mode else "Contact your administrator if you need access."
            ),
        )
        return document.encode("utf-8")

    def create_account(self, name, email, password, role, profile_id, profile, tenant_id="local"):
        if not name or len(name) > 120:
            raise HttpError("400 Bad Request", "Enter a name of 1 to 120 characters.")
        if not valid_email(email):
            raise HttpError("400 Bad Request", "Enter a valid email address.")
        validate_password(password)
        user_id = secrets.token_urlsafe(18)
        doc = dict(profile)
        doc.update({"name": name, "email": email, "platformId": user_id, "role": role})
        if role == "admin":
            doc["levels"] = {}
            doc["opts"] = []
        with self.connect() as db:
            try:
                existing_profile = db.execute(
                    "SELECT data FROM records WHERE tenant_id=? AND collection='erpusers' AND id=?",
                    (tenant_id, profile_id),
                ).fetchone()
                if existing_profile:
                    old_profile = json.loads(existing_profile["data"])
                    if old_profile.get("platformId"):
                        raise HttpError("409 Conflict", "That profile is already linked to an account.")
                db.execute(
                    "INSERT INTO users (id,tenant_id,name,email,email_normalized,password_hash,is_admin,is_active) "
                    "VALUES (?,?,?,?,?,?,?,1)",
                    (user_id, tenant_id, name, email, email.lower(), hash_password(password), 1 if role == "admin" else 0),
                )
                db.execute(
                    "INSERT INTO records(tenant_id,collection,id,data) VALUES(?,'erpusers',?,?) "
                    "ON CONFLICT(tenant_id,collection,id) DO UPDATE SET data=excluded.data,updated_at=CURRENT_TIMESTAMP",
                    (tenant_id, profile_id, json.dumps(doc, ensure_ascii=False)),
                )
            except self.db_integrity_errors as exc:
                raise HttpError("409 Conflict", "That email or profile already exists.") from exc
        return user_id

    def find_user_id(self, email, tenant_id="local"):
        with self.connect() as db:
            row = db.execute(
                "SELECT id FROM users WHERE tenant_id=? AND email_normalized = ?",
                (tenant_id, email.lower()),
            ).fetchone()
        if not row:
            raise HttpError("500 Internal Server Error", "Could not load the new administrator account.")
        return row["id"]

    def activate_route(self, environ, start_response, session, sid, is_new, method, path="/activate"):
        if self.saas_mode:
            user = self.user_for(session)
            return self.redirect(
                start_response,
                "/billing" if user else ("/signup" if self.organization_count() == 0 else "/login"),
                sid, is_new,
            )
        if self.license.valid():
            user = self.user_for(session)
            if not (user and user["is_admin"]):
                return self.redirect(start_response, "/", sid, is_new)
        json_type = "application/json; charset=utf-8"
        if path == "/activate/status":
            try:
                result = {"status": self.license.check_order()}
            except LicenseError as exc:
                result = {"status": "error", "error": str(exc)}
            return self.respond(start_response, "200 OK", json_bytes(result), sid, is_new, json_type)
        if path == "/activate/cancel" and method == "POST":
            self.read_body(environ, session, form=True)
            self.license.cancel_order()
            return self.redirect(start_response, "/activate", sid, is_new)
        if path == "/activate/order" and method == "POST":
            form = self.read_body(environ, session, form=True)
            try:
                self.license.create_order(
                    str(form.get("customer", "")).strip(), str(form.get("email", "")).strip(), str(form.get("plan", "")))
            except LicenseError as exc:
                return self.respond(start_response, "400 Bad Request", self.activate_page(session, str(exc)), sid, is_new)
            return self.redirect(start_response, "/activate", sid, is_new)
        if method == "POST":
            form = self.read_body(environ, session, form=True)
            try:
                self.license.activate(form.get("license_key", ""))
            except LicenseError as exc:
                return self.respond(start_response, "400 Bad Request", self.activate_page(session, str(exc)), sid, is_new)
            return self.redirect(start_response, "/", sid, is_new)
        return self.respond(start_response, "200 OK", self.activate_page(session), sid, is_new)

    def activate_page(self, session, error=""):
        csrf = html_escape(session.get("csrf", ""))
        info = self.license.info
        if info:
            heading = "License"
            summary = "Licensed to {} until {} ({} days left).".format(
                html_escape(info.get("customer", "")), html_escape(info.get("expires", "")), self.license.days_left()
            )
        else:
            heading = "Activate NextTransit ERP"
            summary = html_escape(self.license.error)
        error_box = '<p class="error">{}</p>'.format(html_escape(error)) if error else ""

        shop = ""
        if self.license.server_enabled():
            order = self.license.pending_order()
            if order:
                plan = order.get("plan") or {}
                checkout_url = str(order.get("checkout_url") or "")
                payment_link = (
                    '<p><a href="{}" target="_blank" rel="noopener noreferrer">'
                    'Continue to secure Chargily payment</a></p>'.format(html_escape(checkout_url))
                    if checkout_url else ""
                )
                instructions = (
                    "Complete payment in the secure Chargily checkout."
                    if checkout_url else order.get("instructions", "")
                )
                shop = (
                    '<h2>Order NT-{id} pending</h2><p class="intro">{plan} — {price:,} DZD</p>'
                    '<p class="intro">{instructions}</p>'
                    '{payment_link}'
                    '<p class="intro">This page checks the payment automatically and activates the license.</p>'
                    '<form method="post" action="/activate/cancel"><input type="hidden" name="_csrf_token" value="{csrf}">'
                    '<button type="submit">Cancel this order</button></form>'
                    '<script>setInterval(function(){{fetch("/activate/status",{{credentials:"same-origin"}})'
                    '.then(function(r){{return r.json()}}).then(function(d){{'
                    'if(d.status==="activated"){{location.href="/"}}else if(d.status==="rejected"){{location.reload()}}'
                    '}}).catch(function(){{}})}},10000)</script>'
                ).format(
                    id=int(order["order_id"]), plan=html_escape(plan.get("name", "")), price=int(plan.get("price_dzd", 0)),
                    instructions=html_escape(instructions), payment_link=payment_link, csrf=csrf,
                )
            else:
                try:
                    plans = self.license.fetch_plans()
                except LicenseError as exc:
                    plans = []
                    shop = '<p class="intro">{}</p>'.format(html_escape(str(exc)))
                if plans:
                    options = "".join(
                        '<option value="{}">{} — {:,} DZD — {} days</option>'.format(
                            html_escape(p["id"]), html_escape(p["name"]), int(p["price_dzd"]), int(p["days"]))
                        for p in plans
                    )
                    shop = (
                        '<h2>Buy or renew</h2><form method="post" action="/activate/order">'
                        '<label>Company name<input name="customer" required maxlength="120" value="{customer}"></label>'
                        '<label>Email<input type="email" name="email" required maxlength="254"></label>'
                        '<label>Plan<select name="plan" required>{options}</select></label>'
                        '<input type="hidden" name="_csrf_token" value="{csrf}">'
                        '<button type="submit">Order license</button></form>'
                    ).format(customer=html_escape((info or {}).get("customer", "")), options=options, csrf=csrf)

        document = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>{heading} · NextTransit ERP</title><link rel="stylesheet" href="/static/style.css">'
            '</head><body><main class="auth-shell"><section class="auth-card">'
            '<div class="brand"><div class="brand-mark">NT</div><div><strong>NextTransit</strong><span>ERP</span></div></div>'
            '<h1>{heading}</h1><p class="intro">{summary}</p>{error_box}'
            '<p class="intro">Computer code: <strong>{machine}</strong></p>'
            '{shop}'
            '<h2>I already have a key</h2>'
            '<form method="post" action="/activate">'
            '<label>License key<textarea name="license_key" required maxlength="4000" rows="5" '
            'style="width:100%;font-family:monospace"></textarea></label>'
            '<input type="hidden" name="_csrf_token" value="{csrf}">'
            '<button type="submit">Activate</button></form>'
            '</section></main></body></html>'
        ).format(
            heading=html_escape(heading), summary=summary, error_box=error_box, shop=shop,
            machine=html_escape(self.license.machine), csrf=csrf,
        )
        return document.encode("utf-8")

    def api_route(self, environ, start_response, path, method, session, sid, is_new):
        user = self.user_for(session)
        if path == "/api/session" and method == "GET":
            if not user:
                raise HttpError("401 Unauthorized", "Sign in is required.")
            profile = user.get("_profile")
            license_info = self.tenant_license(user["tenant_id"]) if self.saas_mode else self.license.info
            return self.respond(
                start_response, "200 OK",
                json_bytes({
                    "csrf": session["csrf"],
                    "user": {
                        "id": user["id"], "name": user["name"], "email": user["email"],
                        "isAdmin": bool(user["is_admin"]),
                        "profile": profile,
                    },
                    "license": {
                        "customer": (license_info or {}).get("customer"),
                        "expires": (license_info or {}).get("expires"),
                        "daysLeft": (
                            (date.fromisoformat(license_info["expires"]) - date.today()).days
                            if license_info else None
                        ),
                        "modules": (license_info or {}).get("modules"),
                    },
                }), sid, is_new, "application/json; charset=utf-8",
            )
        if path in {"/api/logout", "/logout"}:
            return self.logout_route(environ, start_response, session, sid, method)
        if not user:
            raise HttpError("401 Unauthorized", "Sign in is required.")
        self.require_erp_access(user)
        tenant_id = user["tenant_id"]
        if method == "DELETE" and not self.csrf_ok(environ, session):
            raise HttpError("403 Forbidden", "Your session token is invalid. Reload the page and try again.")
        if path == "/api/assets":
            return self.assets_route(environ, start_response, method, user, session, sid, is_new)
        if path == "/api/users/search" and method == "GET":
            self.require_admin(user)
            query = parse_qs(environ.get("QUERY_STRING", ""))
            search = (query.get("q", [""])[0] or "").strip().lower()
            with self.connect() as db:
                rows = db.execute(
                    "SELECT id,name FROM users WHERE tenant_id=? AND is_active=1 ORDER BY name LIMIT 200",
                    (tenant_id,),
                ).fetchall()
            hits = [{"id": row["id"], "name": row["name"]} for row in rows if not search or search in row["name"].lower()]
            return self.respond(start_response, "200 OK", json_bytes({"users": hits[:30]}), sid, is_new, "application/json; charset=utf-8")
        if path == "/api/users" and method == "POST":
            self.require_admin(user)
            data = self.read_body(environ, session)
            profile = self.clean_profile(data.get("profile"))
            profile_id = str(data.get("profileId") or "eu_" + secrets.token_hex(8))
            role = profile.get("role", "user")
            if role not in {"user", "admin"}:
                raise HttpError("400 Bad Request", "Invalid user role.")
            uid = self.create_account(
                str(data.get("name", "")).strip(), str(data.get("email", "")).strip().lower(),
                str(data.get("password", "")), role, profile_id, profile, tenant_id,
            )
            return self.respond(start_response, "201 Created", json_bytes({"id": uid, "profileId": profile_id}), sid, is_new, "application/json; charset=utf-8")
        if path.startswith("/api/users/") and method in {"PUT", "PATCH"}:
            self.require_admin(user)
            uid = path.rsplit("/", 1)[-1]
            data = self.read_body(environ, session)
            profile = self.clean_profile(data.get("profile"))
            return self.update_account(uid, profile, data, start_response, sid, is_new, session)
        if path == "/api/snapshot" and method == "GET":
            values = self.collection_snapshot(user)
            return self.respond(start_response, "200 OK", json_bytes({"collections": values}), sid, is_new, "application/json; charset=utf-8")

        parts = path.split("/")
        if len(parts) not in {4, 5} or parts[1:3] != ["api", "data"]:
            raise HttpError("404 Not Found", "Not found.")
        collection = parts[3]
        if collection not in COLLECTIONS:
            raise HttpError("404 Not Found", "Unknown collection.")
        doc_id = parts[4] if len(parts) == 5 else ""
        if method == "GET" and not doc_id:
            self.require_read(user, collection)
            with self.connect() as db:
                rows = db.execute(
                    "SELECT id,data FROM records WHERE tenant_id=? AND collection=? ORDER BY id",
                    (tenant_id, collection),
                ).fetchall()
            docs = []
            for row in rows:
                data = self.visible_record(user, collection, row["id"], json.loads(row["data"]))
                if data is not None:
                    docs.append({"id": row["id"], "data": data})
            return self.respond(
                start_response, "200 OK",
                json_bytes({"docs": docs}),
                sid, is_new, "application/json; charset=utf-8",
            )
        if method in {"POST", "PUT", "PATCH"} and doc_id:
            data = self.read_body(environ, session)
            if method == "POST":
                self.require_write(user, collection, data, creating=True, doc_id=doc_id)
                with self.connect() as db:
                    exists = db.execute(
                        "SELECT 1 FROM records WHERE tenant_id=? AND collection=? AND id=?",
                        (tenant_id, collection, doc_id),
                    ).fetchone()
                if exists:
                    raise HttpError("409 Conflict", "Record already exists.")
                self.write_record(tenant_id, collection, doc_id, data, replace=True)
            else:
                self.require_write(user, collection, data, creating=False, doc_id=doc_id)
                self.write_record(tenant_id, collection, doc_id, data, replace=(method == "PUT"))
            return self.respond(start_response, "200 OK", json_bytes({"ok": True}), sid, is_new, "application/json; charset=utf-8")
        if method == "DELETE" and doc_id:
            self.require_write(user, collection, {}, creating=False, doc_id=doc_id, deleting=True)
            self.delete_record(tenant_id, collection, doc_id, user)
            return self.respond(start_response, "200 OK", json_bytes({"ok": True}), sid, is_new, "application/json; charset=utf-8")
        raise HttpError("405 Method Not Allowed", "Method not allowed.")

    def assets_route(self, environ, start_response, method, user, session, sid, is_new):
        if method == "GET":
            self.require_admin(user)
            with self.connect() as db:
                row = db.execute(
                    "SELECT COUNT(*) AS files, COALESCE(SUM(length(data)),0) AS bytes "
                    "FROM assets WHERE tenant_id=?",
                    (user["tenant_id"],),
                ).fetchone()
            return self.respond(
                start_response, "200 OK",
                json_bytes({"usage": {"files": row["files"], "bytes": row["bytes"], "maxBytes": MAX_STORAGE}}),
                sid, is_new, "application/json; charset=utf-8",
            )
        if method != "POST":
            raise HttpError("405 Method Not Allowed", "Method not allowed.")
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
        except ValueError:
            raise HttpError("400 Bad Request", "Invalid request length.")
        if length <= 0 or length > MAX_BODY:
            raise HttpError("413 Payload Too Large", "Files must be between 1 byte and 20 MB.")
        if not self.csrf_ok(environ, session):
            raise HttpError("403 Forbidden", "Your session token is invalid. Reload the page and try again.")
        content_type = environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower()
        if content_type not in ALLOWED_ASSET_TYPES:
            raise HttpError("415 Unsupported Media Type", "This file type is not accepted.")
        collection = environ.get("HTTP_X_FILE_COLLECTION", "")
        record_id = environ.get("HTTP_X_FILE_RECORD", "")
        if collection not in COLLECTIONS or not record_id:
            raise HttpError("400 Bad Request", "Choose a record before uploading a file.")
        if collection in ADMIN_COLLECTIONS and not user["is_admin"]:
            raise HttpError("403 Forbidden", "Only administrators can add documents to this collection.")
        module = COLLECTION_MODULE.get(collection)
        if module and self.module_level(user, module) < 2:
            raise HttpError("403 Forbidden", "Your profile does not allow adding documents in this module.")
        raw = environ["wsgi.input"].read(length)
        if len(raw) != length:
            raise HttpError("400 Bad Request", "The file upload was incomplete.")
        asset_id = secrets.token_urlsafe(18)
        file_name = unquote(environ.get("HTTP_X_FILE_NAME", "attachment"))[:160] or "attachment"
        with self.connect() as db:
            tenant_id = user["tenant_id"]
            row = db.execute(
                "SELECT COALESCE(SUM(length(data)),0) AS bytes FROM assets WHERE tenant_id=?",
                (tenant_id,),
            ).fetchone()
            if row["bytes"] + length > MAX_STORAGE:
                raise HttpError("413 Payload Too Large", "The file storage limit has been reached.")
            if not db.execute(
                "SELECT 1 FROM records WHERE tenant_id=? AND collection=? AND id=?",
                (tenant_id, collection, record_id),
            ).fetchone():
                raise HttpError("404 Not Found", "The record for this attachment no longer exists.")
            db.execute(
                "INSERT INTO assets(id,tenant_id,owner_id,collection,record_id,content_type,file_name,data) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    asset_id, tenant_id, user["id"], collection, record_id, content_type,
                    file_name, raw if self.pool else sqlite3.Binary(raw),
                ),
            )
        return self.respond(
            start_response, "201 Created",
            json_bytes({"id": asset_id, "sizeBytes": length, "contentType": content_type}),
            sid, is_new, "application/json; charset=utf-8",
        )

    def blob_route(self, environ, start_response, path, sid, is_new, session):
        user = self.user_for(session)
        if not user:
            raise HttpError("401 Unauthorized", "Sign in is required.")
        self.require_erp_access(user)
        asset_id = path.rsplit("/", 1)[-1]
        with self.connect() as db:
            asset = db.execute(
                "SELECT * FROM assets WHERE tenant_id=? AND id=?",
                (user["tenant_id"], asset_id),
            ).fetchone()
        if not asset:
            raise HttpError("404 Not Found", "File not found.")
        if asset["collection"] in ADMIN_COLLECTIONS and not user["is_admin"]:
            raise HttpError("403 Forbidden", "You do not have permission to open this file.")
        module = COLLECTION_MODULE.get(asset["collection"])
        if module and self.module_level(user, module) < 1:
            raise HttpError("403 Forbidden", "You do not have permission to open this file.")
        return self.respond(
            start_response, "200 OK", bytes(asset["data"]), sid, is_new,
            asset["content_type"],
            [("Content-Security-Policy", "sandbox"), ("Content-Disposition", 'inline; filename="attachment"')],
        )

    def clean_profile(self, value):
        if not isinstance(value, dict):
            raise HttpError("400 Bad Request", "A profile is required.")
        if len(json_bytes(value)) > 1_000_000:
            raise HttpError("413 Payload Too Large", "Profile data is too large.")
        profile = dict(value)
        levels = profile.get("levels", {})
        opts = profile.get("opts", {})
        if not isinstance(levels, dict) or not isinstance(opts, (dict, list)):
            raise HttpError("400 Bad Request", "Profile access rights have an invalid format.")
        if isinstance(opts, list):
            profile["opts"] = {str(item): True for item in opts if isinstance(item, str)}
        for date_key in ("validFrom", "validTo"):
            date_value = profile.get(date_key)
            if date_value:
                try:
                    date.fromisoformat(str(date_value))
                except ValueError as exc:
                    raise HttpError("400 Bad Request", "Profile dates must be valid calendar dates.") from exc
        return profile

    def update_account(self, uid, profile, data, start_response, sid, is_new, session):
        tenant_id = str(session.get("tenant_id") or "local")
        with self.connect() as db:
            db.execute("BEGIN")
            user = db.execute(
                "SELECT * FROM users WHERE tenant_id=? AND id=?",
                (tenant_id, uid),
            ).fetchone()
            if not user:
                raise HttpError("404 Not Found", "User account not found.")
            email = str(data.get("email") or user["email"]).strip().lower()
            name = str(profile.get("name") or data.get("name") or user["name"]).strip()
            if not valid_email(email):
                raise HttpError("400 Bad Request", "Enter a valid email address.")
            if not name or len(name) > 120:
                raise HttpError("400 Bad Request", "Enter a name of 1 to 120 characters.")
            role = profile.get("role", "user")
            if role not in {"user", "admin"}:
                raise HttpError("400 Bad Request", "Invalid user role.")
            password_hash = user["password_hash"]
            new_password = str(data.get("password") or "")
            if new_password:
                validate_password(new_password)
                password_hash = hash_password(new_password)
            old_profile_row = self.profile_record_for_user(db, tenant_id, uid)
            old_profile = json.loads(old_profile_row["data"]) if old_profile_row else None
            was_admin = bool(user["is_admin"] and user["is_active"] and self.profile_is_live_admin(old_profile))
            becomes_admin = role == "admin" and self.profile_is_live_admin(profile)
            if was_admin and not becomes_admin:
                count = self.active_admin_count(db, tenant_id)
                if count <= 1:
                    raise HttpError("409 Conflict", "The last active administrator cannot be removed or suspended.")
            profile_id = str(data.get("profileId") or "")
            if not profile_id:
                existing = self.profile_record_for_user(db, tenant_id, uid)
                profile_id = existing["id"] if existing else "eu_" + secrets.token_hex(8)
            linked_profile = self.profile_record_for_user(db, tenant_id, uid)
            if linked_profile and linked_profile["id"] != profile_id:
                raise HttpError("409 Conflict", "This user is already linked to another profile.")
            profile_with_id = db.execute(
                "SELECT data FROM records WHERE tenant_id=? AND collection='erpusers' AND id=?",
                (tenant_id, profile_id),
            ).fetchone()
            if profile_with_id:
                linked_uid = json.loads(profile_with_id["data"]).get("platformId")
                if linked_uid and linked_uid != uid:
                    raise HttpError("409 Conflict", "That profile is linked to another user.")
            profile.update({"platformId": uid, "email": email, "name": name, "role": role})
            active = 0 if profile.get("status") == "suspended" else 1
            try:
                db.execute(
                    "UPDATE users SET name=?,email=?,email_normalized=?,password_hash=?,is_admin=?,is_active=? "
                    "WHERE tenant_id=? AND id=?",
                    (name, email, email, password_hash, 1 if becomes_admin else 0, active, tenant_id, uid),
                )
                db.execute(
                    "INSERT INTO records(tenant_id,collection,id,data) VALUES(?,'erpusers',?,?) "
                    "ON CONFLICT(tenant_id,collection,id) DO UPDATE SET data=excluded.data,updated_at=CURRENT_TIMESTAMP",
                    (tenant_id, profile_id, json.dumps(profile, ensure_ascii=False)),
                )
            except self.db_integrity_errors as exc:
                raise HttpError("409 Conflict", "That email or profile already exists.") from exc
        return self.respond(start_response, "200 OK", json_bytes({"ok": True, "profileId": profile_id}), sid, is_new, "application/json; charset=utf-8")

    def profile_record_for_user(self, db, tenant_id, uid):
        rows = db.execute(
            "SELECT id,data FROM records WHERE tenant_id=? AND collection='erpusers'",
            (tenant_id,),
        ).fetchall()
        for row in rows:
            if json.loads(row["data"]).get("platformId") == uid:
                return row
        return None

    def profile_for(self, uid, tenant_id="local"):
        with self.connect() as db:
            row = self.profile_record_for_user(db, tenant_id, uid)
        return json.loads(row["data"]) if row else None

    @staticmethod
    def profile_is_live(profile):
        if not profile or profile.get("status") != "active":
            return False
        today = date.today().isoformat()
        return not (
            (profile.get("validFrom") and profile["validFrom"] > today)
            or (profile.get("validTo") and profile["validTo"] < today)
        )

    @classmethod
    def profile_is_live_admin(cls, profile):
        return bool(cls.profile_is_live(profile) and profile.get("role") == "admin")

    def active_admin_count(self, db, tenant_id):
        rows = db.execute(
            "SELECT id FROM users WHERE tenant_id=? AND is_admin=1 AND is_active=1",
            (tenant_id,),
        ).fetchall()
        count = 0
        for row in rows:
            profile = self.profile_record_for_user(db, tenant_id, row["id"])
            if profile and self.profile_is_live_admin(json.loads(profile["data"])):
                count += 1
        return count

    def collection_snapshot(self, user):
        with self.connect() as db:
            rows = db.execute(
                "SELECT collection,id,data FROM records WHERE tenant_id=? ORDER BY collection,id",
                (user["tenant_id"],),
            ).fetchall()
        output = {collection: [] for collection in COLLECTIONS}
        for row in rows:
            collection = row["collection"]
            data = json.loads(row["data"])
            if collection == "erpusers" and not user["is_admin"]:
                if data.get("platformId") == user["id"]:
                    output[collection].append({"id": row["id"], "data": data})
            else:
                data = self.visible_record(user, collection, row["id"], data)
                if data is not None:
                    output[collection].append({"id": row["id"], "data": data})
        return output

    def visible_record(self, user, collection, doc_id, data):
        if collection == "files":
            return data if self.file_access(user, data, write=False) else None
        if collection == "settings" and not user["is_admin"]:
            if doc_id != "company":
                return None
            data = dict(data)
            restricted = {
                "payroll": "payroll",
                "taxProfile": "taxes",
                "taxConfirm": "taxes",
                "acctCheck": "accounting",
                "scfAccounts": "accounting",
                "scfAccountOverrides": "accounting",
                "scfExpenseMapping": "accounting",
                "closings": "accounting",
                "auditCfg": "audit",
            }
            for key, module in restricted.items():
                if self.module_level(user, module) == 0:
                    data.pop(key, None)
        if self.can_read(user, collection):
            return data
        return None

    def module_enabled(self, module, user=None):
        if module not in LICENSABLE_MODULES:
            return True
        if self.saas_mode:
            license_info = self.tenant_license(user["tenant_id"]) if user else None
            modules = (license_info or {}).get("modules") or []
            return "*" in modules or module in modules
        if not self.license_required:
            return True
        return self.license.allows_module(module)

    def can_read(self, user, collection):
        licensed_module = COLLECTION_MODULE.get(collection)
        if licensed_module and not self.module_enabled(licensed_module, user):
            return False
        if collection in ADMIN_COLLECTIONS:
            return bool(user["is_admin"])
        if collection == "settings":
            return True
        if collection == "erpusers":
            return bool(user["is_admin"])
        if collection == "files":
            return True
        module = COLLECTION_MODULE.get(collection)
        if not module:
            return True
        return self.module_level(user, module) > 0

    def require_read(self, user, collection):
        if not self.can_read(user, collection):
            raise HttpError("403 Forbidden", "You do not have permission to read this collection.")

    def require_erp_access(self, user):
        if self.saas_mode and not self.tenant_license(user["tenant_id"]):
            raise HttpError("402 Payment Required", "Your organization's subscription is inactive or expired.")
        if user["is_admin"]:
            return
        profile = user.get("_profile")
        if not self.profile_is_live(profile):
            raise HttpError("403 Forbidden", "Your user profile is not active.")

    def module_level(self, user, module):
        if not self.module_enabled(module, user):
            return 0
        if user and user["is_admin"]:
            return 3
        profile = user.get("_profile") if user else None
        if not self.profile_is_live(profile):
            return 0
        if profile.get("role") == "admin":
            return 3
        levels = profile.get("levels") or {}
        level = levels.get(module, "none")
        if module in {"subs", "invoices"} and level == "none":
            level = levels.get("sales", "none")
        return LEVEL_SCORE.get(level, 0)

    def require_write(self, user, collection, changes, creating, doc_id="", deleting=False):
        if collection == "audit":
            if not creating:
                raise HttpError("403 Forbidden", "Audit records are append-only.")
            with self.connect() as db:
                exists = db.execute(
                    "SELECT 1 FROM records WHERE tenant_id=? AND collection='audit' AND id=?",
                    (user["tenant_id"], doc_id),
                ).fetchone()
            if exists:
                raise HttpError("409 Conflict", "Audit records cannot be replaced.")
            return
        if collection == "erpusers":
            self.require_admin(user)
            return
        if collection == "settings":
            if user["is_admin"]:
                return
            if doc_id != "company" or self.module_level(user, "catalog") < 2 or not changes:
                raise HttpError("403 Forbidden", "Only administrators can change these settings.")
            keys = set(changes)
            if not keys.issubset(CATALOGUE_FIELDS):
                raise HttpError("403 Forbidden", "Catalogue access only permits catalogue fields.")
            return
        if collection in ADMIN_COLLECTIONS and not user["is_admin"]:
            raise HttpError("403 Forbidden", "Only administrators can change this collection.")
        module = COLLECTION_MODULE.get(collection)
        if module and self.module_level(user, module) < 2:
            raise HttpError("403 Forbidden", "Your profile does not allow changes in this module.")
        if deleting and module in DELETE_OPTIONS and not user["is_admin"]:
            profile = user.get("_profile")
            opts = profile.get("opts") if profile else {}
            if not (isinstance(opts, dict) and opts.get(module + ".delete")):
                raise HttpError("403 Forbidden", "Your profile does not allow deletions in this module.")
        if collection == "files":
            self.require_file_scope(user, doc_id, changes)

    def require_file_scope(self, user, doc_id, changes):
        data = changes
        if doc_id:
            with self.connect() as db:
                row = db.execute(
                    "SELECT data FROM records WHERE tenant_id=? AND collection='files' AND id=?",
                    (user["tenant_id"], doc_id),
                ).fetchone()
            if row:
                data = json.loads(row["data"])
        if not self.file_access(user, data, write=True):
            raise HttpError("403 Forbidden", "Your profile does not allow changes to these files.")

    def file_access(self, user, data, write):
        if not isinstance(data, dict):
            return False
        owner_collection = data.get("coll")
        if owner_collection in ADMIN_COLLECTIONS and not user["is_admin"]:
            return False
        module = COLLECTION_MODULE.get(owner_collection)
        if not module:
            return True
        return self.module_level(user, module) >= (2 if write else 1)

    def require_admin(self, user):
        if not user or not user["is_admin"]:
            raise HttpError("403 Forbidden", "Only an administrator can manage user accounts.")

    def write_record(self, tenant_id, collection, doc_id, data, replace):
        if not isinstance(data, dict) or len(json_bytes(data)) > MAX_BODY:
            raise HttpError("413 Payload Too Large", "Record data is invalid or too large.")
        with self.connect() as db:
            if replace:
                merged = data
            else:
                row = db.execute(
                    "SELECT data FROM records WHERE tenant_id=? AND collection=? AND id=?",
                    (tenant_id, collection, doc_id),
                ).fetchone()
                if not row:
                    raise HttpError("404 Not Found", "Record not found.")
                merged = json.loads(row["data"])
                merged.update(data)
            db.execute(
                "INSERT INTO records(tenant_id,collection,id,data) VALUES(?,?,?,?) "
                "ON CONFLICT(tenant_id,collection,id) DO UPDATE SET data=excluded.data,updated_at=CURRENT_TIMESTAMP",
                (tenant_id, collection, doc_id, json.dumps(merged, ensure_ascii=False, separators=(",", ":"))),
            )

    def delete_record(self, tenant_id, collection, doc_id, user):
        with self.connect() as db:
            row = db.execute(
                "SELECT data FROM records WHERE tenant_id=? AND collection=? AND id=?",
                (tenant_id, collection, doc_id),
            ).fetchone()
            if not row:
                return
            asset_ids = {
                asset["id"] for asset in db.execute(
                    "SELECT id FROM assets WHERE tenant_id=? AND collection=? AND record_id=?",
                    (tenant_id, collection, doc_id),
                ).fetchall()
            }
            if collection == "files":
                file_data = json.loads(row["data"])
                if file_data.get("assetId"):
                    asset_ids.add(str(file_data["assetId"]))
            if asset_ids:
                file_records = db.execute(
                    "SELECT id,data FROM records WHERE tenant_id=? AND collection='files'",
                    (tenant_id,),
                ).fetchall()
                linked_file_ids = [
                    file_record["id"]
                    for file_record in file_records
                    if json.loads(file_record["data"]).get("assetId") in asset_ids
                ]
                db.executemany(
                    "DELETE FROM records WHERE tenant_id=? AND collection='files' AND id=?",
                    ((tenant_id, file_id) for file_id in linked_file_ids),
                )
                db.executemany(
                    "DELETE FROM assets WHERE tenant_id=? AND id=?",
                    ((tenant_id, asset_id) for asset_id in asset_ids),
                )
            if collection == "erpusers":
                profile = json.loads(row["data"])
                uid = profile.get("platformId")
                if uid:
                    account = db.execute(
                        "SELECT is_admin,is_active FROM users WHERE tenant_id=? AND id=?",
                        (tenant_id, uid),
                    ).fetchone()
                    if account and account["is_admin"] and account["is_active"] and self.profile_is_live_admin(profile):
                        count = self.active_admin_count(db, tenant_id)
                        if count <= 1:
                            raise HttpError("409 Conflict", "The last active administrator cannot be deleted.")
                    erased_email = "erased-{}@invalid.invalid".format(hashlib.sha256(uid.encode("utf-8")).hexdigest()[:32])
                    db.execute(
                        "UPDATE users SET name='Erased account',email=?,email_normalized=?,password_hash=?,"
                        "is_admin=0,is_active=0 WHERE tenant_id=? AND id=?",
                        (erased_email, erased_email, hash_password(secrets.token_urlsafe(48)), tenant_id, uid),
                    )
                # Employee and payroll records are retained until an approved retention schedule exists.
            db.execute(
                "DELETE FROM records WHERE tenant_id=? AND collection=? AND id=?",
                (tenant_id, collection, doc_id),
            )


def create_app(config=None):
    return NextTransitApp(config)


def main():
    local_test = os.environ.get("NEXTTRANSIT_LOCAL_TESTING", "").lower() in {"1", "true", "yes"}
    app = create_app({"LICENSE_REQUIRED": not local_test})
    host = os.environ.get("NEXTTRANSIT_HOST", "127.0.0.1")
    port = int(os.environ.get("NEXTTRANSIT_PORT", "5000"))
    print("NextTransit ERP available at http://{}:{}/".format(host, port))
    print("Open the address in a browser. The first run will ask you to create an administrator.")
    with make_server(host, port, app) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
