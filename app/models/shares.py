from config import supabase
from .core import utc_now


def create_share_link(owner_username, stored_name, folder, token, url_secret,
                      encrypted_share_key, expires_at=None, max_visits=None,
                      sync_remote=True):
    """
    Signature changed: takes owner_username/stored_name/folder directly
    instead of a SQLite file_id foreign key.
    """
    folder = folder or ""
    if supabase is None:
        return
    try:
        supabase.table('share_links_sync').upsert({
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


def get_share_link(token):
    if supabase is None:
        return None
    try:
        res = (
            supabase.table('share_links_sync')
            .select("*")
            .eq("token", token)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None
    except Exception as e:
        print(f"Supabase get_share_link error: {e}")
        return None


def list_share_links(owner_username):
    if supabase is None:
        return []
    try:
        shares_res = (
            supabase.table('share_links_sync')
            .select("*")
            .eq("owner_username", owner_username)
            .execute()
        )
        shares = shares_res.data or []

        # Enrich each share with original_name from the files table.
        if shares:
            files_res = (
                supabase.table('files')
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


def revoke_share_link(token, owner_username):
    if supabase is None:
        return
    try:
        supabase.table('share_links_sync').update({"revoked": 1}).match({
            "token": token,
            "owner_username": owner_username,
        }).execute()
    except Exception as e:
        print(f"Supabase revoke_share_link error: {e}")


def increment_share_counter(token, counter_name):
    if counter_name not in {"view_count", "download_count"}:
        raise ValueError("Invalid share counter")
    if supabase is None:
        return
    try:
        row = (
            supabase.table('share_links_sync')
            .select(counter_name)
            .eq("token", token)
            .limit(1)
            .execute()
        )
        if not row.data:
            return
        new_val = (row.data[0].get(counter_name) or 0) + 1
        supabase.table('share_links_sync').update({counter_name: new_val}).eq("token", token).execute()
    except Exception as e:
        print(f"Supabase increment_share_counter error: {e}")
