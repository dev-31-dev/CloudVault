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


def upsert_user(username, password_hash, role="user"):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                role = users.role,
                updated_at = excluded.updated_at
            """,
            (username, password_hash, role, now, now),
        )


def create_user(username, password_hash, role="user", public_key=None, encrypted_private_key=None, private_key_salt=None):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, public_key, encrypted_private_key,
                private_key_salt, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (username, password_hash, role, public_key, encrypted_private_key, private_key_salt, now, now),
        )


def get_user(username):
    with get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def list_users():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM users WHERE username != ? ORDER BY username", (ADMIN_USER,)).fetchall()
    return {row["username"]: {"password": row["password_hash"]} for row in rows}


def list_files(owner_username, folder=""):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM files WHERE owner_username = ? AND folder = ? ORDER BY original_name",
            (owner_username, folder or ""),
        ).fetchall()


def update_user_keys(username, public_key, encrypted_private_key, private_key_salt):
    with get_db() as conn:
        conn.execute(
            """
            UPDATE users
            SET public_key = ?, encrypted_private_key = ?, private_key_salt = ?, updated_at = ?
            WHERE username = ?
            """,
            (public_key, encrypted_private_key, private_key_salt, utc_now(), username),
        )


def delete_user(username):
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username = ?", (username,))


def upsert_file(owner_username, stored_name, original_name, folder, size_bytes, mime_type=None,
                encrypted_path=None, b2_key=None, encryption_version=2):
    now = utc_now()
    folder = folder or ""
    with get_db() as conn:
        conn.execute(
            '''
            INSERT INTO files (
                owner_username, stored_name, original_name, folder, size_bytes,
                mime_type, encrypted_path, b2_key, encryption_version, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(owner_username, folder, stored_name) DO UPDATE SET
                original_name = excluded.original_name,
                size_bytes = excluded.size_bytes,
                mime_type = excluded.mime_type,
                encrypted_path = excluded.encrypted_path,
                b2_key = excluded.b2_key,
                encryption_version = excluded.encryption_version,
                updated_at = excluded.updated_at
            ''',
            (
                owner_username, stored_name, original_name, folder, size_bytes,
                mime_type, encrypted_path, b2_key, encryption_version, now, now,
            ),
        )
        row = conn.execute(
            "SELECT id FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder, stored_name),
        ).fetchone()
    
    # Supabase Sync
    if supabase is not None:
        try:
            supabase.table('files').upsert({
                "owner_username": owner_username,
                "stored_name": stored_name,
                "original_name": original_name,
                "folder": folder,
                "size_bytes": size_bytes,
                "mime_type": mime_type,
                "encrypted_path": encrypted_path,
                "b2_key": b2_key,
                "encryption_version": encryption_version
            }).execute()
        except Exception as e:
            print(f"Supabase upsert_file error: {e}")

    return row["id"]


def get_file(owner_username, stored_name, folder=""):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder or "", stored_name),
        ).fetchone()


def get_file_by_id(file_id):
    with get_db() as conn:
        return conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()


def delete_file(owner_username, stored_name, folder=""):
    with get_db() as conn:
        conn.execute(
            "DELETE FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder or "", stored_name),
        )


def delete_files_in_folder(owner_username, folder_prefix):
    folder_prefix = (folder_prefix or "").rstrip("/")
    with get_db() as conn:
        conn.execute(
            "DELETE FROM files WHERE owner_username = ? AND (folder = ? OR folder LIKE ?)",
            (owner_username, folder_prefix, f"{folder_prefix}/%"),
        )


def move_file(owner_username, stored_name, current_folder, target_folder):
    with get_db() as conn:
        conn.execute(
            """
            UPDATE files
            SET folder = ?, updated_at = ?
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
            """,
            (target_folder or "", utc_now(), owner_username, current_folder or "", stored_name),
        )


def upsert_file_key(file_id, username, encrypted_file_key, access_role="owner"):
    with get_db() as conn:
        conn.execute(
            '''
            INSERT INTO file_keys (file_id, username, encrypted_file_key, access_role, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(file_id, username) DO UPDATE SET
                encrypted_file_key = excluded.encrypted_file_key,
                access_role = excluded.access_role
            ''',
            (file_id, username, encrypted_file_key, access_role, utc_now()),
        )
        row = conn.execute("SELECT owner_username, stored_name, folder FROM files WHERE id = ?", (file_id,)).fetchone()
    
    # Supabase Sync
    if supabase is not None and row:
        try:
            supabase.table('file_keys_sync').upsert({
                "owner_username": row["owner_username"],
                "stored_name": row["stored_name"],
                "folder": row["folder"],
                "username": username,
                "encrypted_file_key": encrypted_file_key,
                "access_role": access_role
            }).execute()
        except Exception as e:
            print(f"Supabase upsert_file_key error: {e}")


def get_file_key(file_id, username):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM file_keys WHERE file_id = ? AND username = ?",
            (file_id, username),
        ).fetchone()


def create_share_link(file_id, owner_username, token, url_secret, encrypted_share_key, expires_at=None,
                      max_visits=None):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO share_links (
                file_id, owner_username, token, url_secret, encrypted_share_key, expires_at,
                max_views, max_downloads, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                owner_username,
                token,
                url_secret,
                encrypted_share_key,
                expires_at,
                max_visits,
                None,
                now,
                now,
            ),
        )


def get_share_link(token):
    with get_db() as conn:
        return conn.execute("SELECT * FROM share_links WHERE token = ?", (token,)).fetchone()


def list_share_links(owner_username):
    with get_db() as conn:
        return conn.execute(
            """
            SELECT share_links.*, files.original_name, files.stored_name, files.folder
            FROM share_links
            JOIN files ON files.id = share_links.file_id
            WHERE share_links.owner_username = ?
            ORDER BY share_links.created_at DESC
            """,
            (owner_username,),
        ).fetchall()


def revoke_share_link(token, owner_username):
    with get_db() as conn:
        conn.execute(
            """
            UPDATE share_links
            SET revoked = 1, updated_at = ?
            WHERE token = ? AND owner_username = ?
            """,
            (utc_now(), token, owner_username),
        )


def increment_share_counter(token, counter_name):
    if counter_name not in {"view_count", "download_count"}:
        raise ValueError("Invalid share counter")
    with get_db() as conn:
        conn.execute(
            f"UPDATE share_links SET {counter_name} = {counter_name} + 1, updated_at = ? WHERE token = ?",
            (utc_now(), token),
        )


def record_share_event(share_link_id, event_type, ip_hash=None, bytes_transferred=0):
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO share_events (share_link_id, event_type, ip_hash, bytes_transferred, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (share_link_id, event_type, ip_hash, bytes_transferred or 0, utc_now()),
        )


def record_transfer_event(username, event_type, source, bytes_transferred):
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO transfer_events (username, event_type, source, bytes_transferred, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, event_type, source, bytes_transferred or 0, utc_now()),
        )


def get_transfer_usage(username=None):
    today = datetime.now(timezone.utc).date().isoformat()
    params = [today]
    where = "WHERE date(created_at) = ? AND source = 'bucket'"
    if username:
        where += " AND username = ?"
        params.append(username)

    with get_db() as conn:
        total = conn.execute(
            f"SELECT COALESCE(SUM(bytes_transferred), 0) AS bytes FROM transfer_events {where}",
            params,
        ).fetchone()["bytes"]
        by_user = conn.execute(
            """
            SELECT username, COALESCE(SUM(bytes_transferred), 0) AS bytes
            FROM transfer_events
            WHERE date(created_at) = ? AND source = 'bucket'
            GROUP BY username
            ORDER BY bytes DESC
            """,
            (today,),
        )
        rows = by_user.fetchall()

    return total, rows
