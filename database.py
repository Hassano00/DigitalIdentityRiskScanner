"""SQLite connection and base schema."""
import os
import secrets
import sqlite3
from contextlib import contextmanager
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_PATH = os.environ.get("SCANNER_DB") or os.path.join(BASE_DIR, "scans.db")


# ---------------------------------------------------------------- database --
@contextmanager
def get_db():
    """Yield a SQLite connection, commit on success, always close."""
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   email_hash TEXT NOT NULL,
                   email_domain TEXT NOT NULL,
                   status TEXT NOT NULL,
                   risk_score INTEGER NOT NULL,
                   risk_level TEXT NOT NULL,
                   breach_count INTEGER NOT NULL,
                   breach_names TEXT NOT NULL DEFAULT '',
                   created_at TEXT NOT NULL
               )""")
        db.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   username TEXT NOT NULL UNIQUE,
                   password_hash TEXT NOT NULL,
                   created_at TEXT NOT NULL
               )""")
        # upgrade an older scans table
        cols = {r["name"] for r in db.execute("PRAGMA table_info(scans)")}
        if "user_id" not in cols:
            db.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER")
        if "details" not in cols:
            db.execute("ALTER TABLE scans ADD COLUMN details TEXT")

        # privacy centre and monitoring tables
        user_cols = {r["name"] for r in db.execute("PRAGMA table_info(users)")}
        for name, decl in (
            ("email", "TEXT"),
            ("failed_logins", "INTEGER NOT NULL DEFAULT 0"),
            ("locked_until", "TEXT"),
            ("pref_reuse", "TEXT"),
            ("pref_mfa", "TEXT"),
        ):
            if name not in user_cols:
                db.execute(f"ALTER TABLE users ADD COLUMN {name} {decl}")

        db.execute(
            """CREATE TABLE IF NOT EXISTS meta (
                   key TEXT PRIMARY KEY,
                   value TEXT NOT NULL
               )""")
        if not db.execute("SELECT 1 FROM meta WHERE key='identifier_salt'").fetchone():
            db.execute("INSERT INTO meta (key, value) VALUES ('identifier_salt', ?)",
                       (secrets.token_hex(32),))
        db.execute(
            """CREATE TABLE IF NOT EXISTS password_resets (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   token_hash TEXT NOT NULL UNIQUE,
                   expires_at TEXT NOT NULL,
                   used INTEGER NOT NULL DEFAULT 0
               )""")

        db.execute(
            """CREATE TABLE IF NOT EXISTS one_time_secrets (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   kind TEXT NOT NULL,
                   value TEXT NOT NULL,
                   expires_at TEXT NOT NULL,
                   used INTEGER NOT NULL DEFAULT 0
                )""")
        db.execute(
            """CREATE TABLE IF NOT EXISTS user_sessions (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   token_hash TEXT NOT NULL UNIQUE,
                   created_at TEXT NOT NULL,
                   last_seen TEXT NOT NULL,
                   ip TEXT,
                   user_agent TEXT,
                   revoked INTEGER NOT NULL DEFAULT 0
               )""")
        db.execute(
            """CREATE TABLE IF NOT EXISTS api_keys (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   name TEXT NOT NULL,
                   key_hash TEXT NOT NULL UNIQUE,
                   prefix TEXT NOT NULL,
                   created_at TEXT NOT NULL,
                   last_used TEXT,
                   revoked INTEGER NOT NULL DEFAULT 0
               )""")
        db.execute(
            """CREATE TABLE IF NOT EXISTS watchlist (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   identifier TEXT NOT NULL,
                   kind TEXT NOT NULL,
                   created_at TEXT NOT NULL,
                   last_checked TEXT,
                   last_score INTEGER,
                   last_status TEXT,
                   last_breach_names TEXT,
                   last_profiles TEXT,
                   consent INTEGER NOT NULL DEFAULT 0
               )""")
        db.execute(
            """CREATE TABLE IF NOT EXISTS notifications (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   watch_id INTEGER,
                   title TEXT NOT NULL,
                   message TEXT NOT NULL,
                   created_at TEXT NOT NULL,
                   read_at TEXT
               )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id)")
        # failed logins are counted per (account, client IP) so one attacker
        # cannot lock a victim out of their own account from elsewhere
        db.execute(
            """CREATE TABLE IF NOT EXISTS login_attempts (
                   user_id INTEGER NOT NULL,
                   ip TEXT NOT NULL,
                   fails INTEGER NOT NULL DEFAULT 0,
                   locked_until TEXT,
                   updated_at TEXT NOT NULL,
                   PRIMARY KEY (user_id, ip)
               )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id)")
        db.execute(
            """CREATE TABLE IF NOT EXISTS trusted_devices (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   user_id INTEGER NOT NULL,
                   token_hash TEXT NOT NULL UNIQUE,
                   created_at TEXT NOT NULL,
                   last_used TEXT NOT NULL,
                   user_agent TEXT,
                   expires_at TEXT NOT NULL,
                   revoked INTEGER NOT NULL DEFAULT 0
               )""")
        db.execute("CREATE INDEX IF NOT EXISTS idx_trusted_user ON trusted_devices(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_watch_user ON watchlist(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_notify_user ON notifications(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_oneshot_user"
                   " ON one_time_secrets(user_id, kind)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_apikeys_user ON api_keys(user_id)")
        watch_cols = {r["name"] for r in db.execute("PRAGMA table_info(watchlist)")}
        for name, decl in (("consent", "INTEGER NOT NULL DEFAULT 0"),
                           ("reuse", "TEXT"), ("mfa", "TEXT"),
                           ("last_checked_ts", "INTEGER")):
            if name not in watch_cols:
                db.execute(f"ALTER TABLE watchlist ADD COLUMN {name} {decl}")
