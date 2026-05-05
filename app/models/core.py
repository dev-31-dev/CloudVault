import os
import sqlite3
from datetime import datetime, timezone
from config import ADMIN_USER, db_path, supabase


def utc_now():
    return datetime.now(timezone.utc).isoformat()

def get_db():
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                public_key TEXT,
                encrypted_private_key TEXT,
                private_key_salt TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_username TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                folder TEXT NOT NULL DEFAULT '',
                size_bytes INTEGER NOT NULL DEFAULT 0,
                mime_type TEXT,
                encrypted_path TEXT,
                b2_key TEXT,
                encryption_version INTEGER NOT NULL DEFAULT 2,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(owner_username, folder, stored_name),
                FOREIGN KEY(owner_username) REFERENCES users(username) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS file_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                encrypted_file_key TEXT NOT NULL,
                access_role TEXT NOT NULL DEFAULT 'owner',
                created_at TEXT NOT NULL,
                UNIQUE(file_id, username),
                FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE,
                FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS share_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                owner_username TEXT NOT NULL,
                token TEXT NOT NULL UNIQUE,
                url_secret TEXT,
                encrypted_share_key TEXT,
                expires_at TEXT,
                max_views INTEGER,
                view_count INTEGER NOT NULL DEFAULT 0,
                max_downloads INTEGER,
                download_count INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE,
                FOREIGN KEY(owner_username) REFERENCES users(username) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS share_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                share_link_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                ip_hash TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(share_link_id) REFERENCES share_links(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS transfer_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                bytes_transferred INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            """
        )
        ensure_column(conn, "share_links", "url_secret", "TEXT")
        ensure_column(conn, "share_events", "bytes_transferred", "INTEGER NOT NULL DEFAULT 0")

def ensure_column(conn, table_name, column_name, column_type):
    columns = [row["name"] for row in conn.execute(f"PRAGMA table_info({table_name})")]
    if column_name not in columns:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")

