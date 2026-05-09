import config
from .core import utc_now

def upsert_file(owner_username, stored_name, original_name, folder, size_bytes,
                mime_type=None, encrypted_path=None, b2_key=None, encryption_version=2,
                preview_ext=None):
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
            "encrypted_path": encrypted_path,
            "b2_key": b2_key,
            "encryption_version": encryption_version,
            "preview_ext": preview_ext,
            "updated_at": utc_now(),
        }, on_conflict='owner_username,folder,stored_name').execute()
        return res.data[0]['id'] if res.data else None
    except Exception as e:
        print(f"Supabase upsert_file error: {e}")
        return None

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

def get_file_by_id(file_id):
    if config.supabase is None:
        return None
    try:
        res = config.supabase.table('files').select("*").eq("id", file_id).limit(1).execute()
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_file_by_id error: {e}")
        return None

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

def upsert_file_key(owner_username, stored_name, folder, username, encrypted_file_key, access_role="owner"):
    """
    Signature changed from (file_id, username, ...) to
    (owner_username, stored_name, folder, username, ...) to match the
    Supabase file_keys_sync composite primary key.
    """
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

def get_file_key(owner_username, stored_name, folder, username):
    """
    Signature changed from (file_id, username) to
    (owner_username, stored_name, folder, username) to match the
    Supabase file_keys_sync composite primary key.
    """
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
