import os
import hashlib
import re
import base64
from datetime import datetime, timedelta, timezone
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
from config import users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.models import *


def sync_users_from_supabase():
    """Mirror Supabase users into local SQLite before syncing FK-dependent rows."""
    if supabase is None:
        return 0

    response = supabase.table('users').select('*').execute()
    synced = 0
    for user in response.data:
        username = user.get('username')
        password_hash = user.get('password_hash')
        if not username or not password_hash:
            print(f"Skipping Supabase user with missing username/password_hash: {user}")
            continue
        try:
            upsert_user(
                username,
                password_hash,
                user.get("role", "user"),
                user.get("public_key"),
                user.get("encrypted_private_key"),
                user.get("private_key_salt"),
                sync_remote=False,
            )
            synced += 1
        except Exception as e:
            print(f"Skipping Supabase user {username}: {e}")
    return synced


def load_users():
    users = {}
    try:
        users = list_users()
    except Exception as e:
        print(f"SQLite load users error: {e}")

    if supabase is not None:
        try:
            sync_users_from_supabase()
            response = supabase.table('users').select('*').execute()
            for user in response.data:
                username = user['username']
                password_hash = user['password_hash']
                users[username] = {"password": password_hash}
            return users
        except Exception as e:
            print(f"Supabase load error: {e}")

    return users

def load_database_from_supabase():
    if supabase is None:
        return
    try:
        print("Syncing database from Supabase...")
        # 1. Sync Users first. Files have a foreign key to users(username).
        user_count = sync_users_from_supabase()
        print(f"Supabase user sync complete: {user_count} users mirrored.")

        # 2. Sync Files
        files_res = supabase.table('files').select('*').execute()
        file_count = 0
        for f in files_res.data:
            try:
                from app.models import upsert_file
                upsert_file(f['owner_username'], f['stored_name'], f['original_name'], f['folder'], f['size_bytes'], f['mime_type'], f['encrypted_path'], f['b2_key'], f['encryption_version'])
                file_count += 1
            except Exception as e:
                print(f"Skipping file {f.get('stored_name')} owner={f.get('owner_username')}: {e}")
        print(f"Supabase file sync complete: {file_count} files mirrored.")
        
        # 3. Sync File Keys after files exist locally.
        keys_res = supabase.table('file_keys_sync').select('*').execute()
        key_count = 0
        for k in keys_res.data:
            try:
                from app.models import get_file, upsert_file_key
                row = get_file(k['owner_username'], k['stored_name'], k['folder'])
                if row:
                    upsert_file_key(row['id'], k['username'], k['encrypted_file_key'], k['access_role'])
                    key_count += 1
                else:
                    print(f"Skipping key without local file {k['stored_name']} owner={k['owner_username']} folder={k.get('folder', '')!r}")
            except Exception as e:
                print(f"Skipping orphaned key {k['stored_name']}: {e}")
        print(f"Supabase file key sync complete: {key_count} keys mirrored.")
                
        # 4. Sync Share Links. This table is optional for older Supabase setups.
        try:
            shares_res = supabase.table('share_links_sync').select('*').execute()
        except Exception as e:
            print(f"Skipping Supabase share link sync: {e}")
            shares_res = None

        if shares_res:
            for s in shares_res.data:
                try:
                    from app.models import get_file, create_share_link, get_share_link
                    row = get_file(s['owner_username'], s['stored_name'], s['folder'])
                    if row and not get_share_link(s['token']):
                        create_share_link(row['id'], s['owner_username'], s['token'], s['url_secret'],
                                          s['encrypted_share_key'], s['expires_at'], s['max_views'], sync_remote=False)
                        # If it was revoked or had views, update it
                        with get_db() as conn:
                            conn.execute("UPDATE share_links SET view_count = ?, download_count = ?, revoked = ? WHERE token = ?",
                                         (s['view_count'], s['download_count'], s['revoked'], s['token']))
                except Exception as e:
                    print(f"Skipping orphaned share link {s['token']}: {e}")
                
        print("Supabase database sync complete.")
    except Exception as e:
        print(f"Error syncing from Supabase: {e}")

def save_users(users):
    try:
        for username, data in users.items():
            password_hash = data.get("password")
            if password_hash:
                upsert_user(username, password_hash)
    except Exception as e:
        print(f"SQLite save users error: {e}")

def sync_user_to_b2(username):
    """Sync a single user's local encrypted files to B2."""
    if not s3_client:
        return {"error": "B2 not configured", "uploaded": 0, "skipped": 0}

    existing_b2_keys = set()
    prefix = f"{username}/encrypted/"
    try:
        paginator = s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=B2_BUCKET_NAME, Prefix=prefix):
            for obj in page.get('Contents', []):
                existing_b2_keys.add(obj['Key'])
    except Exception as e:
        return {"error": str(e), "uploaded": 0, "skipped": 0}

    uploaded = 0
    skipped = 0
    errors = []

    user_enc_dir = os.path.join(users_dir, username, "encrypted")
    if not os.path.isdir(user_enc_dir):
        return {"uploaded": 0, "skipped": 0, "errors": 0}

    for root, dirs, files in os.walk(user_enc_dir):
        for fname in files:
            if not fname.endswith('.e'):
                continue
            local_path = os.path.join(root, fname)
            rel_path = os.path.relpath(root, user_enc_dir)
            if rel_path == '.':
                b2_key = f"{username}/encrypted/{fname}"
            else:
                rel_path = rel_path.replace('\\', '/')
                b2_key = f"{username}/encrypted/{rel_path}/{fname}"

            try:
                s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
                uploaded += 1
                existing_b2_keys.add(b2_key)
            except Exception as e:
                errors.append(str(e))

    return {"uploaded": uploaded, "skipped": skipped, "errors": len(errors)}

def push_single_file_to_b2(username, rel_key):
    """Push a single local file to B2 by its relative key."""
    if not s3_client:
        return False, "B2 not configured"

    user_enc_dir = os.path.join(users_dir, username, "encrypted")
    local_path = os.path.join(user_enc_dir, rel_key.replace('/', os.sep))
    if not os.path.exists(local_path):
        return False, "Local file not found"

    b2_key = f"{username}/encrypted/{rel_key}"
    try:
        s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
        return True, "Uploaded to cloud"
    except Exception as e:
        return False, str(e)



def sync_local_to_b2():
    """
    Sync all local encrypted files and cache previews to B2.
    Refreshes encrypted user files from local storage so object bytes stay
    aligned with the locally stored file-key metadata.
    Returns a dict with sync stats.
    """
    if not s3_client:
        return {"error": "B2 client not configured", "uploaded": 0, "skipped": 0}

    uploaded = 0
    skipped = 0
    errors = []

    # --- 0. Get all existing keys in B2 to avoid HeadObject 403 errors ---
    existing_b2_keys = set()
    try:
        paginator = s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=B2_BUCKET_NAME):
            for obj in page.get('Contents', []):
                existing_b2_keys.add(obj['Key'])
    except Exception as e:
        print(f"Failed to list B2 objects for sync: {e}")
        return {"error": str(e), "uploaded": 0, "skipped": 0}

    # --- 1. Sync user encrypted files ---
    if os.path.exists(users_dir):
        for username in os.listdir(users_dir):
            user_enc_dir = os.path.join(users_dir, username, "encrypted")
            if not os.path.isdir(user_enc_dir):
                continue

            for root, dirs, files in os.walk(user_enc_dir):
                for filename in files:
                    if not filename.endswith('.e'):
                        continue

                    local_path = os.path.join(root, filename)
                    # Build the B2 key: username/encrypted/[subfolder/]filename
                    rel_path = os.path.relpath(root, user_enc_dir)
                    if rel_path == '.':
                        b2_key = f"{username}/encrypted/{filename}"
                    else:
                        rel_path = rel_path.replace('\\', '/')
                        b2_key = f"{username}/encrypted/{rel_path}/{filename}"

                    try:
                        s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
                        uploaded += 1
                        existing_b2_keys.add(b2_key)
                        print(f"Synced to B2: {b2_key}")
                    except Exception as e:
                        errors.append(f"{b2_key}: {e}")
                        print(f"Sync upload failed for {b2_key}: {e}")

    # --- 2. Sync cache/preview files ---
    if os.path.exists(cache_dir):
        for filename in os.listdir(cache_dir):
            local_path = os.path.join(cache_dir, filename)
            if not os.path.isfile(local_path):
                continue

            b2_key = f"cache/{filename}"
            if b2_key in existing_b2_keys:
                skipped += 1
            else:
                try:
                    s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
                    uploaded += 1
                    existing_b2_keys.add(b2_key)
                    print(f"Synced preview to B2: {b2_key}")
                except Exception as e:
                    errors.append(f"{b2_key}: {e}")
                    print(f"Sync preview failed for {b2_key}: {e}")

    result = {
        "uploaded": uploaded,
        "skipped": skipped,
        "errors": len(errors),
        "error_details": errors[:10]  # Cap at 10 for readability
    }
    print(f"Sync complete: {uploaded} uploaded, {skipped} already in bucket, {len(errors)} errors")
    return result
