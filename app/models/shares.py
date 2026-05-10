"""
Database operations for sharing files in Supabase.
"""
import config
from .core import utc_now

# Create a new share link for a file
def create_share_link(owner_username, stored_name, folder, token, url_secret,
                      encrypted_share_key, expires_at=None, max_visits=None,
                      sync_remote=True):
    folder = folder or ""
    if config.supabase is None:
        return
    try:
        config.supabase.table('share_links_sync').upsert({
            "owner_username": owner_username,
            "stored_name": stored_name,
            "folder": folder,
            "token": token,
            "url_secret": url_secret,
            "encrypted_share_key": encrypted_share_key,
            "expires_at": expires_at,
            "max_views": max_visits,
            "max_downloads": None,
        }).execute()
    except Exception as e:
        print(f"Supabase create_share_link error: {e}")

# Get share link details using a unique token
def get_share_link(token):
    if config.supabase is None:
        return None
    try:
        res = (
            config.supabase.table('share_links_sync')
            .select("*")
            .eq("token", token)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_share_link error: {e}")
        return None

# List all share links created by a specific user
def list_share_links(owner_username):
    if config.supabase is None:
        return []
    try:
        shares_res = (
            config.supabase.table('share_links_sync')
            .select("*")
            .eq("owner_username", owner_username)
            .execute()
        )
        shares = shares_res.data or []

        if shares:
            files_res = (
                config.supabase.table('files')
                .select("stored_name, folder, original_name")
                .eq("owner_username", owner_username)
                .execute()
            )
            file_lookup = {
                (f["folder"] or "", f["stored_name"]): f["original_name"]
                for f in (files_res.data or [])
            }
            for s in shares:
                key = (s.get("folder") or "", s.get("stored_name") or "")
                s["original_name"] = file_lookup.get(key, s.get("stored_name", ""))

        return shares
    except Exception as e:
        print(f"Supabase list_share_links error: {e}")
        return []

# Revoke an existing share link
def revoke_share_link(token, owner_username):
    if config.supabase is None:
        return
    try:
        config.supabase.table('share_links_sync').update({"revoked": 1}).match({
            "token": token,
            "owner_username": owner_username,
        }).execute()
    except Exception as e:
        print(f"Supabase revoke_share_link error: {e}")

# Increment the view or download counter for a share link
def increment_share_counter(token, counter_name):
    if counter_name not in {"view_count", "download_count"}:
        raise ValueError("Invalid share counter")
    if config.supabase is None:
        return
    try:
        row = (
            config.supabase.table('share_links_sync')
            .select(counter_name)
            .eq("token", token)
            .limit(1)
            .execute()
        )
        if not row.data:
            return
        new_val = (row.data[0].get(counter_name) or 0) + 1
        config.supabase.table('share_links_sync').update({counter_name: new_val}).eq("token", token).execute()
    except Exception as e:
        print(f"Supabase increment_share_counter error: {e}")
