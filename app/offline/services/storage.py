"""
Storage management services for B2 cloud and local disk interaction.
"""
import os
from urllib.parse import quote
import config
from config import USERS_DIR as users_dir, CACHE_DIR as cache_dir, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.offline.models import *
from app.offline.services.file_ops import get_file_hash, get_file_extension, format_file_size

# Get total size and count of files in a specific folder locally
def get_folder_stats(username, enc_dir):
    files_by_key = {}
    user_folder = os.path.join(users_dir, username)
    base_enc = os.path.join(user_folder, "encrypted")
    current_folder = os.path.relpath(enc_dir, base_enc)
    if current_folder == '.' or current_folder == base_enc:
        current_folder = ''

    if os.path.exists(enc_dir):
        for f in os.listdir(enc_dir):
            fp = os.path.join(enc_dir, f)
            if os.path.isfile(fp) and f.endswith('.e'):
                files_by_key[f.replace('.e', '')] = os.path.getsize(fp)

    total_size = sum(files_by_key.values())
    file_count = len(files_by_key)

    for unit in ['B', 'KB', 'MB', 'GB']:
        if total_size < 1024:
            return file_count, f"{total_size:.1f} {unit}"
        total_size /= 1024
    return file_count, f"{total_size:.1f} TB"

# Calculate the total recursive encrypted storage usage for a user
def get_user_storage_usage(username, limit_bytes=USER_STORAGE_LIMIT_BYTES):
    files_by_key = _list_local_user_storage(username)
    return _build_usage_payload(sum(files_by_key.values()), len(files_by_key), limit_bytes)

# Retrieve egress/bandwidth usage statistics (currently not implemented)
def get_egress_usage(username=None):
    return None

# Calculate the net storage change that would result from an upload batch
def get_upload_storage_delta(username, files, current_folder):
    enc_dir = os.path.join(users_dir, username, "encrypted")
    if current_folder:
        enc_dir = os.path.join(enc_dir, current_folder)

    upload_bytes = 0
    replaced_bytes = 0

    for file in files:
        if not file or not file.filename:
            continue

        stream = file.stream
        original_pos = stream.tell()
        stream.seek(0, os.SEEK_END)
        file_size = stream.tell()
        stream.seek(original_pos)

        stored_name = get_file_hash(username, file.filename) + get_file_extension(file.filename)
        existing_path = os.path.join(enc_dir, stored_name + '.e')
        if os.path.exists(existing_path):
            replaced_bytes += os.path.getsize(existing_path)

        upload_bytes += file_size + 32

    return max(upload_bytes - replaced_bytes, 0)

# Upload a cached file to local storage
def upload_cache_to_b2(cache_filename):
    print(f"Skipping cache upload in LOCAL_MODE: {cache_filename}")

# Download a cached file from local disk
def download_cache_from_b2(cache_filename):
    local_path = os.path.join(cache_dir, cache_filename)
    return os.path.exists(local_path)

# Internal helper to list all encrypted files for a user locally
def _list_local_user_storage(username):
    files_by_key = {}
    base_enc = os.path.join(users_dir, username, "encrypted")
    if os.path.exists(base_enc):
        for root, dirs, files in os.walk(base_enc):
            for f in files:
                if f.endswith('.e'):
                    fp = os.path.join(root, f)
                    rel_path = os.path.relpath(fp, base_enc)
                    files_by_key[rel_path] = os.path.getsize(fp)
    return files_by_key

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

# Generate a URL for a specific object key
def get_presigned_put_url_for_key(b2_key, expires_in=None):
    return f"/api/offline/presigned/{quote(b2_key, safe='/')}"

# Generate a GET URL for a specific object key
def get_presigned_get_url_for_key(b2_key, expires_in=None):
    return f"/api/offline/presigned/{quote(b2_key, safe='/')}"

# Generate a URL for direct upload
def get_presigned_upload_url(username, filename, folder=""):
    b2_key = f"{username}/encrypted/{folder}/{filename}".replace("//", "/").strip("/")
    return get_presigned_put_url_for_key(b2_key)
