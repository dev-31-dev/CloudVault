"""
Storage management services for B2 cloud and local disk interaction.
"""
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
import config
from config import USERS_DIR as users_dir, CACHE_DIR as cache_dir, B2_BUCKET_NAME, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.models import *
from app.services.file_ops import get_file_hash, get_file_extension, format_file_size

# Helper to access the Supabase client
def _supabase():
    return getattr(config, 'supabase', None)

# Helper to access the S3/B2 client
def _s3():
    return getattr(config, 'config.s3_client', None)

# Get total size and count of files in a specific folder, including cloud storage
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

    if config.s3_client:
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
        try:
            response = config.s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
            for obj in response.get('Contents', []):
                key = obj['Key']
                if not key.endswith('.e'):
                    continue
                hashed_file = key.split('/')[-1].replace('.e', '')
                files_by_key.setdefault(hashed_file, obj['Size'])
        except Exception as e:
            print(f"B2 stats failed: {e}")

    total_size = sum(files_by_key.values())
    file_count = len(files_by_key)

    for unit in ['B', 'KB', 'MB', 'GB']:
        if total_size < 1024:
            return file_count, f"{total_size:.1f} {unit}"
        total_size /= 1024
    return file_count, f"{total_size:.1f} TB"

# Calculate the total recursive encrypted storage usage for a user
def get_user_storage_usage(username, limit_bytes=USER_STORAGE_LIMIT_BYTES):
    files_by_key = _list_b2_user_storage(username)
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

# Upload a cached file to the cloud storage bucket
def upload_cache_to_b2(cache_filename):
    if not config.s3_client:
        return
    local_path = os.path.join(cache_dir, cache_filename)
    if not os.path.exists(local_path):
        return
    b2_key = f"cache/{cache_filename}"
    try:
        config.s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
        print(f"Uploaded preview to B2: {cache_filename}")
    except Exception as e:
        print(f"Failed to upload preview to B2: {e}")

# Download a cached file from the cloud storage bucket to local disk
def download_cache_from_b2(cache_filename):
    if not config.s3_client:
        return False
    local_path = os.path.join(cache_dir, cache_filename)
    if os.path.exists(local_path):
        return True
    b2_key = f"cache/{cache_filename}"
    try:
        response = config.s3_client.get_object(Bucket=B2_BUCKET_NAME, Key=b2_key)
        os.makedirs(cache_dir, exist_ok=True)
        with open(local_path, 'wb') as f:
            f.write(response['Body'].read())
        print(f"Downloaded preview from B2: {cache_filename}")
        return True
    except Exception:
        return False

# Internal helper to list all encrypted files for a user in B2
def _list_b2_user_storage(username):
    files_by_key = {}
    if not config.s3_client:
        return files_by_key
    prefix = f"{username}/encrypted/"
    try:
        paginator = config.s3_client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=B2_BUCKET_NAME, Prefix=prefix):
            for obj in page.get('Contents', []):
                key = obj['Key']
                if not key.endswith('.e'):
                    continue
                rel_path = key[len(prefix):]
                files_by_key[rel_path] = obj['Size']
    except Exception as e:
        print(f"B2 user usage failed for {username}: {e}")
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
