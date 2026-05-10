"""
Database operations for user accounts in Supabase.
"""
import config
from config import ADMIN_USER
from .core import utc_now

# Create or update a user record
def upsert_user(
    username,
    password_hash,
    role="user",
    public_key=None,
    encrypted_private_key=None,
    private_key_salt=None,
    sync_remote=True,  
):
    now = utc_now()
    payload = {
        "username": username,
        "password_hash": password_hash,
        "role": role,
        "updated_at": now,
    }
    if public_key is not None:
        payload["public_key"] = public_key
    if encrypted_private_key is not None:
        payload["encrypted_private_key"] = encrypted_private_key
    if private_key_salt is not None:
        payload["private_key_salt"] = private_key_salt
    if config.supabase is not None:
        try:
            config.supabase.table("users").upsert(payload, on_conflict="username").execute()
        except Exception as e:
            print(f"Supabase upsert_user error: {e}")

# Create a new user
def create_user(username, password_hash, role="user", public_key=None,
                encrypted_private_key=None, private_key_salt=None):
    upsert_user(username, password_hash, role, public_key, encrypted_private_key, private_key_salt)

# Get a user record by username
def get_user(username):
    if config.supabase is None:
        return None
    try:
        res = config.supabase.table("users").select("*").eq("username", username).limit(1).execute()
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_user error: {e}")
        return None

# List all users except the administrator
def list_users():
    if config.supabase is None:
        return {}
    try:
        res = (
            config.supabase.table("users")
            .select("username, password_hash")
            .neq("username", ADMIN_USER)
            .order("username")
            .execute()
        )
        return {row["username"]: {"password": row["password_hash"]} for row in res.data}
    except Exception as e:
        print(f"Supabase list_users error: {e}")
        return {}

# Update cryptographic keys for a user
def update_user_keys(username, public_key, encrypted_private_key, private_key_salt):
    if config.supabase is None:
        return
    try:
        config.supabase.table("users").update({
            "public_key": public_key,
            "encrypted_private_key": encrypted_private_key,
            "private_key_salt": private_key_salt,
            "updated_at": utc_now(),
        }).eq("username", username).execute()
    except Exception as e:
        print(f"Supabase update_user_keys error: {e}")

# Delete a user record
def delete_user(username):
    if config.supabase is None:
        return
    try:
        config.supabase.table("users").delete().eq("username", username).execute()
    except Exception as e:
        print(f"Supabase delete_user error: {e}")
