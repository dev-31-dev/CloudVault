import os
import sqlite3
from datetime import datetime, timezone
from config import ADMIN_USER, db_path, supabase
from .core import utc_now, get_db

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
            }, on_conflict='owner_username,folder,stored_name').execute()
        except Exception as e:
            print(f"Supabase upsert_file error: {e}")

    return row["id"]

def get_file(owner_username, stored_name, folder=""):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder or "", stored_name),
        ).fetchone()

def list_files(owner_username, folder=""):
    with get_db() as conn:
        return conn.execute(
            """
            SELECT * FROM files
            WHERE owner_username = ? AND folder = ?
            ORDER BY original_name
            """,
            (owner_username, folder or ""),
        ).fetchall()

def get_file_by_id(file_id):
    with get_db() as conn:
        return conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()

def delete_file(owner_username, stored_name, folder=""):
    folder = folder or ""
    with get_db() as conn:
        conn.execute(
            "DELETE FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder, stored_name),
        )
    
    if supabase is not None:
        try:
            supabase.table('files').delete().match({
                "owner_username": owner_username,
                "folder": folder,
                "stored_name": stored_name
            }).execute()
            supabase.table('file_keys_sync').delete().match({
                "owner_username": owner_username,
                "folder": folder,
                "stored_name": stored_name
            }).execute()
        except Exception as e:
            print(f"Supabase delete_file error: {e}")

def delete_files_in_folder(owner_username, folder_prefix):
    folder_prefix = (folder_prefix or "").rstrip("/")
    with get_db() as conn:
        conn.execute(
            "DELETE FROM files WHERE owner_username = ? AND (folder = ? OR folder LIKE ?)",
            (owner_username, folder_prefix, f"{folder_prefix}/%"),
        )
        
    if supabase is not None:
        try:
            # Supabase doesn't support LIKE deletes via the basic SDK easily,
            # so we'll fetch matching files and delete them.
            res = supabase.table('files').select('stored_name, folder').eq('owner_username', owner_username).execute()
            for f in res.data:
                f_folder = f['folder']
                if f_folder == folder_prefix or f_folder.startswith(f"{folder_prefix}/"):
                    supabase.table('files').delete().match({
                        "owner_username": owner_username,
                        "folder": f_folder,
                        "stored_name": f['stored_name']
                    }).execute()
                    supabase.table('file_keys_sync').delete().match({
                        "owner_username": owner_username,
                        "folder": f_folder,
                        "stored_name": f['stored_name']
                    }).execute()
        except Exception as e:
            print(f"Supabase delete_files_in_folder error: {e}")

def move_file(owner_username, stored_name, current_folder, target_folder):
    current_folder = current_folder or ""
    target_folder = target_folder or ""
    with get_db() as conn:
        conn.execute(
            """
            UPDATE files
            SET folder = ?, updated_at = ?
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
            """,
            (target_folder, utc_now(), owner_username, current_folder, stored_name),
        )
        
    if supabase is not None:
        try:
            supabase.table('files').update({"folder": target_folder}).match({
                "owner_username": owner_username,
                "folder": current_folder,
                "stored_name": stored_name
            }).execute()
            supabase.table('file_keys_sync').update({"folder": target_folder}).match({
                "owner_username": owner_username,
                "folder": current_folder,
                "stored_name": stored_name
            }).execute()
        except Exception as e:
            print(f"Supabase move_file error: {e}")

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
            }, on_conflict='owner_username,folder,stored_name,username').execute()
        except Exception as e:
            print(f"Supabase upsert_file_key error: {e}")

def get_file_key(file_id, username):
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM file_keys WHERE file_id = ? AND username = ?",
            (file_id, username),
        ).fetchone()

