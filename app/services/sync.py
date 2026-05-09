import os
from config import users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME
from app.models import list_users, upsert_user


def load_users():
    """Return {username: {"password": hash}} dict sourced from Supabase."""
    try:
        return list_users()
    except Exception as e:
        print(f"Supabase load_users error: {e}")
        return {}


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
        "error_details": errors[:10],
    }
    print(f"Sync complete: {uploaded} uploaded, {skipped} already in bucket, {len(errors)} errors")
    return result
