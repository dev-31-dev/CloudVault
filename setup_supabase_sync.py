import re
import os

def update_db_py():
    with open('db.py', 'r', encoding='utf-8') as f:
        content = f.read()

    # 1. Import supabase
    content = content.replace("from config import ADMIN_USER, db_path", "from config import ADMIN_USER, db_path, supabase")

    # 2. upsert_file
    upsert_file_new = """def upsert_file(owner_username, stored_name, original_name, folder, size_bytes, mime_type=None,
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

    return row["id"]"""

    content = re.sub(r'def upsert_file\(.*?\).*?return row\["id"\]', upsert_file_new, content, flags=re.DOTALL)

    # 3. upsert_file_key
    upsert_file_key_new = """def upsert_file_key(file_id, username, encrypted_file_key, access_role="owner"):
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
            print(f"Supabase upsert_file_key error: {e}")"""
    
    content = re.sub(r'def upsert_file_key\(.*?\).*?\(file_id, username, encrypted_file_key, access_role, utc_now\(\)\),\n        \)', upsert_file_key_new, content, flags=re.DOTALL)

    # 4. delete_file
    delete_file_new = """def delete_file(owner_username, stored_name, folder=""):
    with get_db() as conn:
        conn.execute(
            "DELETE FROM files WHERE owner_username = ? AND folder = ? AND stored_name = ?",
            (owner_username, folder or "", stored_name),
        )
    if supabase is not None:
        try:
            supabase.table('files').delete().eq('owner_username', owner_username).eq('folder', folder or "").eq('stored_name', stored_name).execute()
        except Exception as e:
            print(f"Supabase delete_file error: {e}")"""
    content = re.sub(r'def delete_file\(.*?\).*?\)\n        \)', delete_file_new, content, flags=re.DOTALL)

    with open('db.py', 'w', encoding='utf-8') as f:
        f.write(content)

def update_utils_py():
    with open('utils.py', 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Insert load_database_from_supabase after load_users
    load_db_func = """
def load_database_from_supabase():
    if supabase is None:
        return
    try:
        print("Syncing database from Supabase...")
        # 1. Sync Files
        files_res = supabase.table('files').select('*').execute()
        for f in files_res.data:
            from db import upsert_file
            upsert_file(f['owner_username'], f['stored_name'], f['original_name'], f['folder'], f['size_bytes'], f['mime_type'], f['encrypted_path'], f['b2_key'], f['encryption_version'])
        
        # 2. Sync File Keys
        keys_res = supabase.table('file_keys_sync').select('*').execute()
        for k in keys_res.data:
            from db import get_file, upsert_file_key
            row = get_file(k['owner_username'], k['stored_name'], k['folder'])
            if row:
                upsert_file_key(row['id'], k['username'], k['encrypted_file_key'], k['access_role'])
                
        print("Supabase database sync complete.")
    except Exception as e:
        print(f"Error syncing from Supabase: {e}")
"""
    if "def load_database_from_supabase" not in content:
        content = content.replace("def save_users(users):", load_db_func + "\ndef save_users(users):")
    
    with open('utils.py', 'w', encoding='utf-8') as f:
        f.write(content)

def update_app_py():
    with open('app.py', 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Add call to load_database_from_supabase after load_users()
    if "load_database_from_supabase()" not in content:
        content = content.replace("users = load_users()", "users = load_users()\nfrom utils import load_database_from_supabase\nload_database_from_supabase()")
        
    with open('app.py', 'w', encoding='utf-8') as f:
        f.write(content)

if __name__ == "__main__":
    update_db_py()
    update_utils_py()
    update_app_py()
    print("Hybrid logic applied successfully.")
