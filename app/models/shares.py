import os
import sqlite3
from datetime import datetime, timezone
from config import ADMIN_USER, db_path, supabase
from .core import utc_now, get_db

def create_share_link(file_id, owner_username, token, url_secret, encrypted_share_key, expires_at=None,
                      max_visits=None, sync_remote=True):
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
        row = conn.execute("SELECT stored_name, folder FROM files WHERE id = ?", (file_id,)).fetchone()
        
    if sync_remote and supabase is not None and row:
        try:
            supabase.table('share_links_sync').upsert({
                "owner_username": owner_username,
                "stored_name": row["stored_name"],
                "folder": row["folder"],
                "token": token,
                "url_secret": url_secret,
                "encrypted_share_key": encrypted_share_key,
                "expires_at": expires_at,
                "max_views": max_visits,
                "max_downloads": None
            }).execute()
        except Exception as e:
            print(f"Supabase create_share_link error: {e}")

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
        
    if supabase is not None:
        try:
            supabase.table('share_links_sync').update({"revoked": 1}).match({
                "token": token,
                "owner_username": owner_username
            }).execute()
        except Exception as e:
            print(f"Supabase revoke_share_link error: {e}")

def increment_share_counter(token, counter_name):
    if counter_name not in {"view_count", "download_count"}:
        raise ValueError("Invalid share counter")
    with get_db() as conn:
        conn.execute(
            f"UPDATE share_links SET {counter_name} = {counter_name} + 1, updated_at = ? WHERE token = ?",
            (utc_now(), token),
        )
        row = conn.execute(f"SELECT {counter_name} FROM share_links WHERE token = ?", (token,)).fetchone()
        
    if supabase is not None and row:
        try:
            supabase.table('share_links_sync').update({counter_name: row[counter_name]}).match({"token": token}).execute()
        except Exception as e:
            print(f"Supabase increment_share_counter error: {e}")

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

