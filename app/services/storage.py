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
from app.services.file_ops import get_file_hash, get_file_extension, format_file_size


def b2_download_bytes(b2_key):
    """Download a file from B2 and return its bytes, or None on failure."""
    if not s3_client:
        return None
    try:
        response = s3_client.get_object(Bucket=B2_BUCKET_NAME, Key=b2_key)
        return response['Body'].read()
    except Exception as e:
        print(f"B2 download failed for {b2_key}: {e}")
        return None

def b2_delete_object(b2_key):
    """Delete a file from B2. Returns True on success."""
    if not s3_client:
        return False
    try:
        s3_client.delete_object(Bucket=B2_BUCKET_NAME, Key=b2_key)
        print(f"Deleted from B2: {b2_key}")
        return True
    except Exception as e:
        print(f"B2 delete failed for {b2_key}: {e}")
        return False

def get_encrypted_file_bytes(file_row):
    enc_bytes = None
    source = None
    enc_path = file_row["encrypted_path"]

    if enc_path and os.path.exists(enc_path):
        with open(enc_path, "rb") as f:
            enc_bytes = f.read()
        source = "local"
    elif s3_client and file_row["b2_key"]:
        enc_bytes = b2_download_bytes(file_row["b2_key"])
        source = "bucket" if enc_bytes else None
        if enc_bytes and enc_path:
            os.makedirs(os.path.dirname(enc_path), exist_ok=True)
            with open(enc_path, "wb") as f:
                f.write(enc_bytes)

    return enc_bytes, source

def get_folder_stats(username, enc_dir):
    """Get total size and count of files (including B2)"""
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

    if s3_client:
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
            
        try:
            response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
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

def get_user_storage_usage(username, limit_bytes=USER_STORAGE_LIMIT_BYTES):
    """Get recursive encrypted storage usage for one user, merging local and B2 copies."""
    files_by_key = _list_local_user_storage(username)
    for rel_path, size in _list_b2_user_storage(username).items():
        files_by_key.setdefault(rel_path, size)

    return _build_usage_payload(sum(files_by_key.values()), len(files_by_key), limit_bytes)

def get_egress_usage(username=None):
    """Get bucket egress observed by this app for the current UTC day."""
    FREE_EGRESS_BYTES = 1 * 1024 * 1024 * 1024
    total_bytes, rows = get_transfer_usage(username)
    usage = _build_usage_payload(total_bytes, 0, FREE_EGRESS_BYTES)
    usage['users'] = {
        row['username']: {
            'bytes': row['bytes'],
            'size': format_file_size_precise(row['bytes']),
            'pct': _storage_percent(row['bytes'], FREE_EGRESS_BYTES),
        }
        for row in rows
    }
    return usage

def get_upload_storage_delta(username, files, current_folder):
    """Return encrypted-at-rest bytes that would be added by this upload batch."""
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

def get_user_sync_status(username):
    """Compare local and B2 files to show sync status for the Cloud segment."""
    local_files = _list_local_user_storage(username)
    b2_files = _list_b2_user_storage(username)
    all_keys = set(local_files.keys()) | set(b2_files.keys())

    result = []
    for key in sorted(all_keys):
        in_local = key in local_files
        in_cloud = key in b2_files

        parts = key.replace('\\', '/').rstrip('/').split('/')
        enc_filename = parts[-1]
        filename = enc_filename[:-2] if enc_filename.endswith('.e') else enc_filename
        folder = '/'.join(parts[:-1]) if len(parts) > 1 else ''

        file_row = get_file(username, filename, folder)
        original_name = file_row["original_name"] if file_row else filename

        if in_local and in_cloud:
            status = 'synced'
        elif in_local:
            status = 'local_only'
        else:
            status = 'cloud_only'

        size = local_files.get(key, 0) or b2_files.get(key, 0)

        result.append({
            'key': key,
            'filename': filename,
            'original_name': original_name,
            'folder': folder,
            'local_size': local_files.get(key, 0),
            'cloud_size': b2_files.get(key, 0),
            'size': size,
            'size_formatted': format_file_size(size),
            'status': status,
        })

    local_only_count = sum(1 for f in result if f['status'] == 'local_only')
    cloud_only_count = sum(1 for f in result if f['status'] == 'cloud_only')
    synced_count = sum(1 for f in result if f['status'] == 'synced')

    return {
        'files': result,
        'local_only_count': local_only_count,
        'cloud_only_count': cloud_only_count,
        'synced_count': synced_count,
        'total_count': len(result),
        'b2_connected': s3_client is not None,
    }

def upload_cache_to_b2(cache_filename):
    """Upload a cached preview file to B2"""
    if not s3_client:
        return
    local_path = os.path.join(cache_dir, cache_filename)
    if not os.path.exists(local_path):
        return
    
    b2_key = f"cache/{cache_filename}"
    try:
        s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
        print(f"Uploaded preview to B2: {cache_filename}")
    except Exception as e:
        print(f"Failed to upload preview to B2: {e}")

def download_cache_from_b2(cache_filename):
    """Download a cached preview file from B2"""
    if not s3_client:
        return False
    local_path = os.path.join(cache_dir, cache_filename)
    if os.path.exists(local_path):
        return True
        
    b2_key = f"cache/{cache_filename}"
    try:
        response = s3_client.get_object(Bucket=B2_BUCKET_NAME, Key=b2_key)
        os.makedirs(cache_dir, exist_ok=True)
        with open(local_path, 'wb') as f:
            f.write(response['Body'].read())
        print(f"Downloaded preview from B2: {cache_filename}")
        return True
    except:
        return False

def _list_b2_user_storage(username):
    files_by_key = {}
    if not s3_client:
        return files_by_key

    prefix = f"{username}/encrypted/"
    try:
        paginator = s3_client.get_paginator('list_objects_v2')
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

def _list_local_user_storage(username):
    files_by_key = {}
    user_enc_dir = os.path.join(users_dir, username, "encrypted")
    if not os.path.isdir(user_enc_dir):
        return files_by_key

    for root, dirs, files in os.walk(user_enc_dir):
        for filename in files:
            if not filename.endswith('.e'):
                continue
            local_path = os.path.join(root, filename)
            if not os.path.isfile(local_path):
                continue
            rel_path = os.path.relpath(local_path, user_enc_dir).replace('\\', '/')
            files_by_key[rel_path] = os.path.getsize(local_path)

    return files_by_key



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
