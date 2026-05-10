"""
File operation utilities for hashing, sorting, formatting, and batch management.
"""
import os
import shutil
import hashlib
import re
import base64
from datetime import datetime, timedelta, timezone
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
import config
from config import USERS_DIR as users_dir, CACHE_DIR as cache_dir, B2_BUCKET_NAME, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.models import *

from app.services.chunked_storage import delete_b2_objects_with_prefix
from app.models.files import get_file

# Generate a unique hash for a file based on username and filename
def get_file_hash(username, original_filename):
    data = f"{username}:{original_filename}".encode()
    return hashlib.sha256(data).hexdigest()[:16]  

# Extract the file extension from a filename
def get_file_extension(filename):
    if '.' in filename:
        return '.' + filename.rsplit('.', 1)[1]
    return ''

# Convert a size in bytes to a human-readable format
def format_file_size(size_bytes):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"

# Sort a list of file info dictionaries based on a criteria
def sort_files(files_info, sort_by='name'):
    if sort_by == 'name':
        return sorted(files_info, key=lambda x: x['original'].lower())
    elif sort_by == 'date':
        return sorted(files_info, key=lambda x: x['modified'], reverse=True)
    elif sort_by == 'size':
        return sorted(files_info, key=lambda x: x['size'], reverse=True)
    elif sort_by == 'type':
        return sorted(files_info, key=lambda x: (x['type'], x['original'].lower()))
    return files_info

# Parse an optional string as a positive integer
def parse_optional_positive_int(value):
    if value is None or str(value).strip() == "":
        return None
    parsed = int(value)
    return parsed if parsed > 0 else None

# Determine the MIME type of a file based on its extension
def get_mime_type(original_name):
    ext = get_file_extension(original_name).lower()
    mime_types = {
        '.mp4': 'video/mp4',
        '.webm': 'video/webm',
        '.mov': 'video/quicktime',
        '.avi': 'video/x-msvideo',
        '.mkv': 'video/x-matroska',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.png': 'image/png',
        '.gif': 'image/gif',
        '.mp3': 'audio/mpeg',
        '.wav': 'audio/wav',
        '.ogg': 'audio/ogg',
    }
    return mime_types.get(ext, 'application/octet-stream')

# Parse a human-readable expiry string into a UTC ISO timestamp
def parse_share_expiry(value, timezone_offset_minutes=None):
    if not value:
        return None
    expires_at = datetime.fromisoformat(value)
    if expires_at.tzinfo is None:
        offset = int(timezone_offset_minutes or 0)
        expires_at = expires_at.replace(tzinfo=timezone(timedelta(minutes=-offset)))
    return expires_at.astimezone(timezone.utc).isoformat()

# Check if a share link timestamp has passed
def share_is_expired(expires_at):
    if not expires_at:
        return False
    return datetime.fromisoformat(expires_at) <= datetime.now(timezone.utc)

# Batch delete files from local disk, B2, and the database
def delete_files_helper(username, files_list, current_folder):
    print(f"DELETE TRACE [START]: delete_files_helper called for user '{username}', files: {files_list}, folder: '{current_folder}'", flush=True)
    user_folder = os.path.join(users_dir, username)
    enc_folder = (
        os.path.join(user_folder, "encrypted", current_folder)
        if current_folder
        else os.path.join(user_folder, "encrypted")
    )

    deleted_count = 0

    for filename in files_list:

        row = get_file(username, filename, current_folder or "")
        if not row:
            continue

        chunk_dir = os.path.join(enc_folder, filename)

        if os.path.isdir(chunk_dir):
            shutil.rmtree(chunk_dir)
            deleted_count += 1

        if config.s3_client:
            storage_prefix = row.get("storage_prefix")
            manifest_key = row.get("manifest_key")
            
            print(f"DELETE TRACE: filename={filename}, storage_prefix={storage_prefix}, manifest_key={manifest_key}", flush=True)

            if storage_prefix:
                delete_b2_objects_with_prefix(storage_prefix)
            
            preview_key = row.get("preview_key")
            if preview_key:
                print(f"DELETE TRACE: Deleting preview key {preview_key} using version-aware logic.", flush=True)
                delete_b2_objects_with_prefix(preview_key)

        db_delete_file(username, filename, current_folder)

        for ext in ["_thumb.jpg.e", "_strip.jpg.e", "_grid.jpg.e", "_preview.mp4.e"]:
            cache_path = os.path.join(cache_dir, filename + ext)
            if os.path.exists(cache_path):
                try:
                    os.remove(cache_path)
                except Exception:
                    pass

    return deleted_count

# Batch move files to a new target folder
def move_files_helper(username, files_list, current_folder, target_folder):
    for filename in files_list:
        db_move_file(username, filename, current_folder, target_folder)
