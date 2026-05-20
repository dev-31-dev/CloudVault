"""
Database operations for files stored in SQLite (Offline Mode).
"""
import logging
import os
import shutil
import config
from app.offline.database import get_connection, utc_now

logger = logging.getLogger(__name__)

def _chunked_layout_prefix(username, folder, stored_name):
    folder = (folder or "").strip("/").replace("\\", "/")
    base = f"{username}/encrypted"
    if folder:
        base = f"{base}/{folder}"
    return f"{base}/{stored_name}"

def _manifest_key(username, folder, stored_name):
    return f"{_chunked_layout_prefix(username, folder, stored_name)}/manifest.e"

def upsert_file(owner_username, stored_name, original_name, folder, size_bytes,
                mime_type=None, storage_prefix=None, manifest_key=None,
                preview_key=None, chunk_count=None, preview_ext=None):
    folder = folder or ""
    now = utc_now()
    conn = get_connection()
    try:
        cursor = conn.cursor()

        cursor.execute('''
            SELECT id FROM files
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (owner_username, folder, stored_name))
        exists = cursor.fetchone()

        if exists:
            cursor.execute('''
                UPDATE files SET
                    original_name = ?,
                    size_bytes = ?,
                    mime_type = ?,
                    storage_prefix = ?,
                    manifest_key = ?,
                    preview_key = ?,
                    chunk_count = ?,
                    preview_ext = ?,
                    updated_at = ?
                WHERE id = ?
            ''', (original_name, size_bytes, mime_type, storage_prefix, manifest_key,
                  preview_key, chunk_count, preview_ext, now, exists['id']))
            conn.commit()
            return exists['id']
        else:
            cursor.execute('''
                INSERT INTO files (
                    owner_username, stored_name, original_name, folder, size_bytes,
                    mime_type, storage_prefix, manifest_key, preview_key,
                    chunk_count, preview_ext, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (owner_username, stored_name, original_name, folder, size_bytes,
                  mime_type, storage_prefix, manifest_key, preview_key,
                  chunk_count, preview_ext, now))
            file_id = cursor.lastrowid
            conn.commit()
            return file_id
    except Exception as e:
        logger.error(f"SQLite upsert_file error: {e}")
        return None
    finally:
        conn.close()

def get_file(owner_username, stored_name, folder=""):
    folder = folder or ""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM files
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
            LIMIT 1
        ''', (owner_username, folder, stored_name))
        row = cursor.fetchone()
        return dict(row) if row else None
    except Exception as e:
        logger.error(f"SQLite get_file error: {e}")
        return None
    finally:
        conn.close()

def list_files(owner_username, folder=""):
    folder = folder or ""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM files
            WHERE owner_username = ? AND folder = ?
            ORDER BY original_name
        ''', (owner_username, folder))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        logger.error(f"SQLite list_files error: {e}")
        return []
    finally:
        conn.close()

def get_file_by_id(file_id):
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM files WHERE id = ? LIMIT 1", (file_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    except Exception as e:
        logger.error(f"SQLite get_file_by_id error: {e}")
        return None
    finally:
        conn.close()

def delete_file(owner_username, stored_name, folder=""):
    folder = folder or ""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            DELETE FROM files
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (owner_username, folder, stored_name))
        cursor.execute('''
            DELETE FROM file_keys_sync
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (owner_username, folder, stored_name))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite delete_file error: {e}")
    finally:
        conn.close()

def delete_files_in_folder(owner_username, folder_prefix):
    folder_prefix = (folder_prefix or "").rstrip("/")
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT stored_name, folder FROM files WHERE owner_username = ?", (owner_username,))
        rows = cursor.fetchall()

        for r in rows:
            f_folder = r['folder']
            if f_folder == folder_prefix or f_folder.startswith(f"{folder_prefix}/"):
                cursor.execute('''
                    DELETE FROM files
                    WHERE owner_username = ? AND folder = ? AND stored_name = ?
                ''', (owner_username, f_folder, r['stored_name']))
                cursor.execute('''
                    DELETE FROM file_keys_sync
                    WHERE owner_username = ? AND folder = ? AND stored_name = ?
                ''', (owner_username, f_folder, r['stored_name']))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite delete_files_in_folder error: {e}")
    finally:
        conn.close()

def move_file(owner_username, stored_name, current_folder, target_folder):
    current_folder = current_folder or ""
    target_folder = target_folder or ""
    now = utc_now()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM files
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
            LIMIT 1
        ''', (owner_username, current_folder, stored_name))
        row = cursor.fetchone()
        if not row:
            return

        base_enc = os.path.join(config.USERS_DIR, owner_username, "encrypted")
        old_path = os.path.join(base_enc, current_folder, stored_name) if current_folder else os.path.join(base_enc, stored_name)
        new_parent = os.path.join(base_enc, target_folder) if target_folder else base_enc
        new_path = os.path.join(new_parent, stored_name)
        if os.path.isdir(old_path) and os.path.abspath(old_path) != os.path.abspath(new_path):
            os.makedirs(new_parent, exist_ok=True)
            if os.path.exists(new_path):
                shutil.rmtree(new_path)
            shutil.move(old_path, new_path)

        storage_prefix = _chunked_layout_prefix(owner_username, target_folder, stored_name) + "/"
        manifest_key = _manifest_key(owner_username, target_folder, stored_name)
        cursor.execute('''
            UPDATE files SET folder = ?, storage_prefix = ?, manifest_key = ?, updated_at = ?
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (target_folder, storage_prefix, manifest_key, now, owner_username, current_folder, stored_name))
        cursor.execute('''
            UPDATE file_keys_sync SET folder = ?
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (target_folder, owner_username, current_folder, stored_name))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite move_file error: {e}")
    finally:
        conn.close()

def rename_file(owner_username, stored_name, folder, new_original_name):
    folder = folder or ""
    now = utc_now()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE files SET original_name = ?, updated_at = ?
            WHERE owner_username = ? AND folder = ? AND stored_name = ?
        ''', (new_original_name, now, owner_username, folder, stored_name))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite rename_file error: {e}")
    finally:
        conn.close()

def upsert_file_key(owner_username, stored_name, folder, username, encrypted_file_key, access_role="owner"):
    folder = folder or ""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT 1 FROM file_keys_sync
            WHERE owner_username = ? AND folder = ? AND stored_name = ? AND username = ?
        ''', (owner_username, folder, stored_name, username))
        exists = cursor.fetchone()

        if exists:
            cursor.execute('''
                UPDATE file_keys_sync SET encrypted_file_key = ?, access_role = ?
                WHERE owner_username = ? AND folder = ? AND stored_name = ? AND username = ?
            ''', (encrypted_file_key, access_role, owner_username, folder, stored_name, username))
        else:
            cursor.execute('''
                INSERT INTO file_keys_sync (owner_username, stored_name, folder, username, encrypted_file_key, access_role)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (owner_username, stored_name, folder, username, encrypted_file_key, access_role))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite upsert_file_key error: {e}")
    finally:
        conn.close()

def get_file_key(owner_username, stored_name, folder, username):
    folder = folder or ""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM file_keys_sync
            WHERE owner_username = ? AND folder = ? AND stored_name = ? AND username = ?
            LIMIT 1
        ''', (owner_username, folder, stored_name, username))
        row = cursor.fetchone()
        return dict(row) if row else None
    except Exception as e:
        logger.error(f"SQLite get_file_key error: {e}")
        return None
    finally:
        conn.close()
