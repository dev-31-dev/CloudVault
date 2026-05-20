"""
Database operations for files stored in Supabase.
"""
import config
from .core import utc_now

# Add or update a file record in the database
def upsert_file(owner_username, stored_name, original_name, folder, size_bytes,
                mime_type=None, storage_prefix=None, manifest_key=None,
                preview_key=None, chunk_count=None, preview_ext=None):
    folder = folder or ""
    if config.supabase is None:
        return None
    try:
        res = config.supabase.table('files').upsert({
            "owner_username": owner_username,
            "stored_name": stored_name,
            "original_name": original_name,
            "folder": folder,
            "size_bytes": size_bytes,
            "mime_type": mime_type,
            "storage_prefix": storage_prefix,
            "manifest_key": manifest_key,
            "preview_key": preview_key,
            "chunk_count": chunk_count,
            "preview_ext": preview_ext,
            "updated_at": utc_now(),
        }, on_conflict='owner_username,folder,stored_name').execute()
        return res.data[0]['id'] if res.data else None
    except Exception as e:
        print(f"Supabase upsert_file error: {e}")
        return None

# Get a file record by owner, name, and folder
def get_file(owner_username, stored_name, folder=""):
    if config.supabase is None:
        return None
    try:
        res = (
            config.supabase.table('files')
            .select("*")
            .eq("owner_username", owner_username)
            .eq("folder", folder or "")
            .eq("stored_name", stored_name)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_file error: {e}")
        return None

# List all files for a user in a specific folder
def list_files(owner_username, folder=""):
    if config.supabase is None:
        return []
    try:
        res = (
            config.supabase.table('files')
            .select("*")
            .eq("owner_username", owner_username)
            .eq("folder", folder or "")
            .order("original_name")
            .execute()
        )
        return res.data
    except Exception as e:
        print(f"Supabase list_files error: {e}")
        return []

# Get a file record by its unique database ID
def get_file_by_id(file_id):
    if config.supabase is None:
        return None
    try:
        res = config.supabase.table('files').select("*").eq("id", file_id).limit(1).execute()
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_file_by_id error: {e}")
        return None

# Delete a file record and its associated keys
def delete_file(owner_username, stored_name, folder=""):
    folder = folder or ""
    if config.supabase is None:
        return
    try:
        config.supabase.table('files').delete().match({
            "owner_username": owner_username,
            "folder": folder,
            "stored_name": stored_name,
        }).execute()
        config.supabase.table('file_keys_sync').delete().match({
            "owner_username": owner_username,
            "folder": folder,
            "stored_name": stored_name,
        }).execute()
    except Exception as e:
        print(f"Supabase delete_file error: {e}")

# Delete all files within a specific folder prefix
def delete_files_in_folder(owner_username, folder_prefix):
    folder_prefix = (folder_prefix or "").rstrip("/")
    if config.supabase is None:
        return
    try:
        res = (
            config.supabase.table('files')
            .select("stored_name, folder")
            .eq("owner_username", owner_username)
            .execute()
        )
        for f in res.data:
            f_folder = f['folder']
            if f_folder == folder_prefix or f_folder.startswith(f"{folder_prefix}/"):
                config.supabase.table('files').delete().match({
                    "owner_username": owner_username,
                    "folder": f_folder,
                    "stored_name": f['stored_name'],
                }).execute()
                config.supabase.table('file_keys_sync').delete().match({
                    "owner_username": owner_username,
                    "folder": f_folder,
                    "stored_name": f['stored_name'],
                }).execute()
    except Exception as e:
        print(f"Supabase delete_files_in_folder error: {e}")

# Move a file to a different folder
def move_file(owner_username, stored_name, current_folder, target_folder):
    current_folder = current_folder or ""
    target_folder = target_folder or ""
    if config.supabase is None:
        return
    try:
        config.supabase.table('files').update({
            "folder": target_folder,
            "updated_at": utc_now(),
        }).match({
            "owner_username": owner_username,
            "folder": current_folder,
            "stored_name": stored_name,
        }).execute()
        config.supabase.table('file_keys_sync').update({
            "folder": target_folder,
        }).match({
            "owner_username": owner_username,
            "folder": current_folder,
            "stored_name": stored_name,
        }).execute()
    except Exception as e:
        print(f"Supabase move_file error: {e}")

# Rename a file's display name without changing its encrypted storage key
def rename_file(owner_username, stored_name, folder, new_original_name):
    if config.supabase is None:
        return
    try:
        config.supabase.table("files").update({
            "original_name": new_original_name,
            "updated_at": utc_now(),
        }).match({
            "owner_username": owner_username,
            "folder": folder or "",
            "stored_name": stored_name,
        }).execute()
    except Exception as e:
        print(f"Supabase rename_file error: {e}")

# Save or update an encrypted file key for a user
def upsert_file_key(owner_username, stored_name, folder, username, encrypted_file_key, access_role="owner"):
    folder = folder or ""
    if config.supabase is None:
        return
    try:
        config.supabase.table('file_keys_sync').upsert({
            "owner_username": owner_username,
            "stored_name": stored_name,
            "folder": folder,
            "username": username,
            "encrypted_file_key": encrypted_file_key,
            "access_role": access_role,
        }, on_conflict='owner_username,folder,stored_name,username').execute()
    except Exception as e:
        print(f"Supabase upsert_file_key error: {e}")

# Retrieve an encrypted file key for a specific user
def get_file_key(owner_username, stored_name, folder, username):
    if config.supabase is None:
        return None
    try:
        res = (
            config.supabase.table('file_keys_sync')
            .select("*")
            .match({
                "owner_username": owner_username,
                "stored_name": stored_name,
                "folder": folder or "",
                "username": username,
            })
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_file_key error: {e}")
        return None
