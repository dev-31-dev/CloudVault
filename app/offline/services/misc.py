"""
Miscellaneous service utilities for file keys, storage records, and usage Payloads.
"""
from app.offline.services.crypto import *
from app.offline.services.storage import *
from app.offline.models import *
from config import USERS_DIR as users_dir, CACHE_DIR as cache_dir, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
import os

# Retrieve the decrypted file key for the current user
def get_file_key_for_current_user(username, password, stored_name, folder=''):
    folder = folder or ""
    file_row = get_file(username, stored_name, folder)
    if not file_row:
        return None
    key_row = get_file_key(username, stored_name, folder, username)
    if not key_row:
        return None
    return decrypt_file_key_for_user(key_row["encrypted_file_key"], username, password)

# Retrieve the file key with detailed logging for debugging decryption issues
def get_file_key_with_decryption_log(username, password, stored_name, folder, enc_bytes, source, operation):
    folder = folder or ""
    file_row = get_file(username, stored_name, folder)
    db_size = file_row["size_bytes"] if file_row else None
    manifest_key = file_row.get("manifest_key") if file_row else None
    b2_object_size = None
    encrypted_size = len(enc_bytes) if enc_bytes is not None else None
    key_row_found = False
    file_id = file_row["id"] if file_row else None

    if file_row:
        key_row_found = (
            get_file_key(
                file_row["owner_username"],
                file_row["stored_name"],
                file_row["folder"] or "",
                username,
            )
            is not None
        )

    if manifest_key:
        # Local manifest file check
        from app.offline.services.chunked_storage import local_manifest_path
        local_path = local_manifest_path(file_row["owner_username"], file_row["folder"] or "", file_row["stored_name"])
        try:
            b2_object_size = os.path.getsize(local_path)
        except Exception as e:
            b2_object_size = "unknown"
            print(
                "DECRYPT_DIAG local_manifest_stat_failed "
                f"operation={operation} username={username} stored_name={stored_name} "
                f"folder={folder!r} manifest_key={manifest_key} error={type(e).__name__}: {e}"
            )

    print(
        "DECRYPT_DIAG pre_decrypt "
        f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
        f"file_row_found={file_row is not None} file_id={file_id} "
        f"file_key_row_found={key_row_found} "
        f"source={source} encrypted_bytes_len={encrypted_size} "
        f"b2_object_size_bytes={b2_object_size} db_size_bytes={db_size} "
        f"manifest_key={manifest_key}"
    )

    if not file_row:
        print(
            "DECRYPT_DIAG missing_file_metadata "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r}"
        )
        return None, file_row, "missing_file_metadata"

    key_row = get_file_key(
        file_row["owner_username"],
        file_row["stored_name"],
        file_row["folder"] or "",
        username,
    )
    if not key_row:
        print(
            "DECRYPT_DIAG missing_file_key_row "
            f"operation={operation} username={username} stored_name={stored_name} folder={folder!r} "
            f"file_id={file_row['id']}"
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

# Save file metadata and the encrypted file key to the database
def save_e2ee_file_record(
    username,
    stored_name,
    original_name,
    folder,
    storage_prefix,
    manifest_key,
    preview_key,
    chunk_count,
    file_key,
    preview_ext=None,
    size_bytes_override=None,
):
    size_bytes = int(size_bytes_override) if size_bytes_override is not None else 0
    file_id = upsert_file(
        username,
        stored_name,
        original_name,
        folder or "",
        size_bytes,
        get_file_extension(original_name).lower(),
        storage_prefix=storage_prefix,
        manifest_key=manifest_key,
        preview_key=preview_key,
        chunk_count=chunk_count,
        preview_ext=preview_ext,
    )
    encrypted_file_key = encrypt_file_key_for_user(file_key, username)
    upsert_file_key(username, stored_name, folder or "", username, encrypted_file_key, "owner")
    return file_id

# Get the full filesystem path for a user's local storage folder
def get_user_path(username, filetype, folder=''):
    base = os.path.join(users_dir, username, filetype)
    return os.path.join(base, folder) if folder else base

# Format a file size in bytes to a human-readable format with 2 decimal places
def format_file_size_precise(size_bytes):
    size_bytes = float(size_bytes or 0)
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.2f} TB"

# Calculate the storage usage percentage
def _storage_percent(used_bytes, limit_bytes):
    if not limit_bytes:
        return 0
    return round(min((used_bytes / limit_bytes) * 100, 100), 1)

# Determine the status of a storage quota (ok, warning, or full)
def _quota_status(used_bytes, limit_bytes):
    if used_bytes >= limit_bytes:
        return "full"
    if used_bytes >= limit_bytes * 0.9:
        return "warning"
    return "ok"

# Construct a dictionary containing detailed storage usage statistics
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

# Retrieve storage usage statistics for all users and the system total
def get_all_users_storage_usage(users):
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

# Retrieve global bucket storage and limit statistics locally
def get_bucket_usage():
    FREE_STORAGE_BYTES = TOTAL_STORAGE_LIMIT_BYTES
    FREE_EGRESS_BYTES = 1 * 1024 * 1024 * 1024
    FREE_CLASS_B = 2500
    FREE_CLASS_C = 2500

    total_size = 0
    file_count = 0
    user_sizes = {}

    try:
        if os.path.exists(users_dir):
            for username in os.listdir(users_dir):
                user_enc_dir = os.path.join(users_dir, username, "encrypted")
                if os.path.isdir(user_enc_dir):
                    for root, dirs, files in os.walk(user_enc_dir):
                        for f in files:
                            if f.endswith('.e'):
                                size = os.path.getsize(os.path.join(root, f))
                                total_size += size
                                file_count += 1
                                user_sizes[username] = user_sizes.get(username, 0) + size
        if os.path.exists(cache_dir):
            for f in os.listdir(cache_dir):
                size = os.path.getsize(os.path.join(cache_dir, f))
                total_size += size
                file_count += 1
                user_sizes['_cache'] = user_sizes.get('_cache', 0) + size
    except Exception as e:
        print(f"Bucket usage check failed: {e}")
        return None

    def fmt(b):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if b < 1024:
                return f"{b:.2f} {unit}"
            b /= 1024
        return f"{b:.2f} TB"

    storage_pct = (total_size / FREE_STORAGE_BYTES) * 100 if FREE_STORAGE_BYTES else 0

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
