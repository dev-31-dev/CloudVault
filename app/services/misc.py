from app.services.crypto import *
from app.services.storage import *
from app.models import *
from config import *
import os
from Crypto.Cipher import AES

def get_file_key_for_current_user(username, password, stored_name, folder=''):
    file_row = get_file(username, stored_name, folder)
    if not file_row:
        return None
    key_row = get_file_key(file_row["id"], username)
    if not key_row:
        return None
    return decrypt_file_key_for_user(key_row["encrypted_file_key"], username, password)

def get_file_key_with_decryption_log(username, password, stored_name, folder, enc_bytes, source, operation):
    """
    Load and unwrap the per-file key while logging enough context to distinguish
    missing key rows, RSA unwrap failures, and AES-GCM failures later.
    """
    folder = folder or ""
    file_row = get_file(username, stored_name, folder)
    db_size = file_row["size_bytes"] if file_row else None
    b2_key = file_row["b2_key"] if file_row else None
    b2_object_size = None
    encrypted_size = len(enc_bytes) if enc_bytes is not None else None
    local_key_row_found = False
    sync_key_row_found = None
    file_id = file_row["id"] if file_row else None

    if file_row:
        local_key_row_found = get_file_key(file_row["id"], username) is not None

    if supabase is not None and file_row:
        try:
            sync_res = (
                supabase.table("file_keys_sync")
                .select("owner_username", count="exact")
                .match({
                    "owner_username": username,
                    "stored_name": stored_name,
                    "folder": folder,
                    "username": username,
                })
                .limit(1)
                .execute()
            )
            sync_key_row_found = bool(sync_res.data)
        except Exception as e:
            sync_key_row_found = "unknown"
            print(
                "DECRYPT_DIAG file_keys_sync_lookup_failed "
                f"operation={operation} username={username} stored_name={stored_name} "
                f"folder={folder!r} error={type(e).__name__}: {e}"
            )

    if s3_client is not None and b2_key:
        try:
            b2_head = s3_client.head_object(Bucket=B2_BUCKET_NAME, Key=b2_key)
            b2_object_size = b2_head.get("ContentLength")
        except Exception as e:
            b2_object_size = "unknown"
            print(
                "DECRYPT_DIAG b2_head_failed "
                f"operation={operation} username={username} stored_name={stored_name} "
                f"folder={folder!r} b2_key={b2_key} error={type(e).__name__}: {e}"
            )

    print(
        "DECRYPT_DIAG pre_decrypt "
        f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
        f"file_row_found={file_row is not None} file_id={file_id} "
        f"file_keys_sync_row_found={sync_key_row_found} local_file_key_row_found={local_key_row_found} "
        f"source={source} encrypted_bytes_len={encrypted_size} "
        f"b2_object_size_bytes={b2_object_size} db_size_bytes={db_size} "
        f"b2_key={b2_key}"
    )

    if not file_row:
        print(
            "DECRYPT_DIAG missing_file_metadata "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r}"
        )
        return None, file_row, "missing_file_metadata"

    key_row = get_file_key(file_row["id"], username)
    if not key_row:
        print(
            "DECRYPT_DIAG missing_file_key_row "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
            f"file_id={file_row['id']} file_keys_sync_row_found={sync_key_row_found}"
        )
        return None, file_row, "missing_file_key_row"

    try:
        key = decrypt_file_key_for_user(key_row["encrypted_file_key"], username, password)
        print(
            "DECRYPT_DIAG rsa_unwrap_succeeded "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
            f"file_id={file_row['id']}"
        )
        return key, file_row, None
    except Exception as e:
        print(
            "DECRYPT_DIAG rsa_unwrap_failed "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
            f"file_id={file_row['id']} error={type(e).__name__}: {e}"
        )
        return None, file_row, "rsa_unwrap_failed"

def save_e2ee_file_record(username, stored_name, original_name, folder, enc_path, b2_key, file_key):
    size_bytes = os.path.getsize(enc_path) if enc_path and os.path.exists(enc_path) else 0
    file_id = upsert_file(
        username,
        stored_name,
        original_name,
        folder or "",
        size_bytes,
        get_file_extension(original_name).lower(),
        enc_path,
        b2_key,
        2,
    )
    encrypted_file_key = encrypt_file_key_for_user(file_key, username)
    upsert_file_key(file_id, username, encrypted_file_key, "owner")
    return file_id

def decrypt_file(input_path, key, output_path, chunk_size=1024*1024*4):
    with open(input_path, "rb") as fin:
        nonce = fin.read(16)
        fin.seek(-16, os.SEEK_END)
        tag_pos = fin.tell()
        fin.seek(16)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

        with open(output_path, "wb") as fout:
            while fin.tell() < tag_pos:
                read_size = min(chunk_size, tag_pos - fin.tell())
                chunk = fin.read(read_size)
                if not chunk:
                    break
                fout.write(cipher.decrypt(chunk))

            fin.seek(tag_pos)
            tag = fin.read(16)
            cipher.verify(tag)

def cleanup_partial_encryptions(username, users_dir):
    """
    Clean up any .partial files from interrupted encryption.
    Call this on login.
    """
    user_folder = os.path.join(users_dir, username)
    enc_dir = os.path.join(user_folder, "encrypted")
    if not os.path.exists(enc_dir):
        return
    partial_files = []
    for root, dirs, files in os.walk(enc_dir):
        for file in files:
            if file.endswith('.partial'):
                partial_files.append(os.path.join(root, file))
    for partial_path in partial_files:
        try:
            os.remove(partial_path)
            print(f"Cleaned up partial encryption: {partial_path}")
        except Exception as e:
            print(f"Failed to clean up {partial_path}: {e}")

def verify_and_cleanup_on_login(username, key, users_dir):
    """
    On login, check for any decrypted files that have valid encrypted versions.
    This handles cases where encryption completed but deletion failed.
    """
    user_folder = os.path.join(users_dir, username)
    dec_dir = os.path.join(user_folder, "decrypted")
    enc_dir = os.path.join(user_folder, "encrypted")
    cleanup_partial_encryptions(username, users_dir)
    if not os.path.exists(dec_dir) or not os.path.exists(enc_dir):
        return
    # Check for decrypted files that have encrypted counterparts
    for root, dirs, files in os.walk(dec_dir):
        rel_path = os.path.relpath(root, dec_dir)
        
        for file in files:
            dec_path = os.path.join(root, file)
            
            if rel_path != '.':
                enc_subdir = os.path.join(enc_dir, rel_path)
            else:
                enc_subdir = enc_dir
            
            enc_path = os.path.join(enc_subdir, file + '.e')
            
            # If encrypted version exists and is complete (no .partial)
            if os.path.exists(enc_path) and not os.path.exists(enc_path + '.partial'):
                # Check if encrypted is newer or same timestamp
                if os.path.getmtime(enc_path) >= os.path.getmtime(dec_path):
                    # Verify size is reasonable
                    dec_size = os.path.getsize(dec_path)
                    enc_size = os.path.getsize(enc_path)
                    
                    if enc_size > (dec_size * 0.95):
                        # Safe to remove decrypted
                        try:
                            os.remove(dec_path)
                            print(f"Login cleanup: Removed {dec_path}")
                        except Exception as e:
                            print(f"Login cleanup failed for {dec_path}: {e}")

def get_user_path(username, filetype, folder=''):
    """Get user folder path with optional subfolder"""
    base = os.path.join(users_dir, username, filetype)
    return os.path.join(base, folder) if folder else base

def format_file_size_precise(size_bytes):
    """Convert bytes to human readable format with two decimal places."""
    size_bytes = float(size_bytes or 0)
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.2f} TB"

def _storage_percent(used_bytes, limit_bytes):
    if not limit_bytes:
        return 0
    return round(min((used_bytes / limit_bytes) * 100, 100), 1)

def _quota_status(used_bytes, limit_bytes):
    if used_bytes >= limit_bytes:
        return "full"
    if used_bytes >= limit_bytes * 0.9:
        return "warning"
    return "ok"

def _build_usage_payload(used_bytes, file_count, limit_bytes):
    remaining_bytes = max(limit_bytes - used_bytes, 0)
    return {
        'used_bytes': used_bytes,
        'used': format_file_size_precise(used_bytes),
        'file_count': file_count,
        'limit_bytes': limit_bytes,
        'limit': format_file_size_precise(limit_bytes),
        'remaining_bytes': remaining_bytes,
        'remaining': format_file_size_precise(remaining_bytes),
        'pct': _storage_percent(used_bytes, limit_bytes),
        'status': _quota_status(used_bytes, limit_bytes),
    }

def get_all_users_storage_usage(users):
    """Get storage usage for all registered users plus aggregate totals."""
    user_usage = {}
    total_used = 0
    total_files = 0

    for username in sorted(users.keys()):
        usage = get_user_storage_usage(username)
        user_usage[username] = usage
        total_used += usage['used_bytes']
        total_files += usage['file_count']

    return {
        'users': user_usage,
        'total': _build_usage_payload(total_used, total_files, TOTAL_STORAGE_LIMIT_BYTES),
        'per_user_limit': format_file_size_precise(USER_STORAGE_LIMIT_BYTES),
    }

def get_bucket_usage():
    """
    Get bucket storage usage by listing all objects.
    Returns usage stats against Backblaze free tier limits.
    """
    # Backblaze B2 free tier limits
    FREE_STORAGE_BYTES = TOTAL_STORAGE_LIMIT_BYTES
    FREE_EGRESS_BYTES = 1 * 1024 * 1024 * 1024     # 1 GB/day
    FREE_CLASS_B = 2500    # downloads/day
    FREE_CLASS_C = 2500    # list/info operations/day

    if not s3_client:
        return None

    total_size = 0
    file_count = 0
    user_sizes = {}  # per-user breakdown

    try:
        # List ALL objects in the bucket (paginate)
        paginator = s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=B2_BUCKET_NAME):
            for obj in page.get('Contents', []):
                total_size += obj['Size']
                file_count += 1
                # Track per-user usage
                key_parts = obj['Key'].split('/')
                if len(key_parts) >= 2 and key_parts[0] != 'cache':
                    username = key_parts[0]
                    user_sizes[username] = user_sizes.get(username, 0) + obj['Size']
                elif key_parts[0] == 'cache':
                    user_sizes['_cache'] = user_sizes.get('_cache', 0) + obj['Size']
    except Exception as e:
        print(f"Bucket usage check failed: {e}")
        return None

    # Format sizes
    def fmt(b):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if b < 1024:
                return f"{b:.2f} {unit}"
            b /= 1024
        return f"{b:.2f} TB"

    storage_pct = (total_size / FREE_STORAGE_BYTES) * 100 if FREE_STORAGE_BYTES else 0

    # Per-user breakdown formatted
    user_breakdown = {}
    for user, size in sorted(user_sizes.items(), key=lambda x: x[1], reverse=True):
        label = "Previews/Cache" if user == '_cache' else user
        user_breakdown[label] = {
            'size': fmt(size),
            'bytes': size,
            'pct': round((size / FREE_STORAGE_BYTES) * 100, 1)
        }

    return {
        'total_size': fmt(total_size),
        'total_bytes': total_size,
        'file_count': file_count,
        'storage_limit': fmt(FREE_STORAGE_BYTES),
        'storage_pct': round(storage_pct, 1),
        'egress_limit': fmt(FREE_EGRESS_BYTES),
        'class_b_limit': FREE_CLASS_B,
        'class_c_limit': FREE_CLASS_C,
        'users': user_breakdown
    }

def pull_single_file_from_b2(username, rel_key):
    """Pull a single file from B2 to local storage."""
    if not s3_client:
        return False, "B2 not configured"

    b2_key = f"{username}/encrypted/{rel_key}"
    enc_bytes = b2_download_bytes(b2_key)
    if not enc_bytes:
        return False, "File not found in bucket"

    user_enc_dir = os.path.join(users_dir, username, "encrypted")
    local_path = os.path.join(user_enc_dir, rel_key.replace('/', os.sep))
    os.makedirs(os.path.dirname(local_path), exist_ok=True)

    with open(local_path, 'wb') as f:
        f.write(enc_bytes)

    return True, "Downloaded to local"

def delete_single_file_from_b2(username, rel_key):
    """Delete a single file from B2 only (keep local copy)."""
    if not s3_client:
        return False, "B2 not configured"

    b2_key = f"{username}/encrypted/{rel_key}"
    success = b2_delete_object(b2_key)
    return success, "Deleted from cloud" if success else "Delete failed"
