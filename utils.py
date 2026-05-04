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

from config import (
    users_dir,
    cache_dir,
    supabase,
    s3_client,
    B2_BUCKET_NAME,
    USER_STORAGE_LIMIT_BYTES,
    TOTAL_STORAGE_LIMIT_BYTES,
)
from db import (
    delete_file as db_delete_file,
    get_file,
    get_file_key,
    get_transfer_usage as db_get_transfer_usage,
    get_user,
    list_files,
    list_users,
    move_file as db_move_file,
    update_user_keys,
    upsert_file,
    upsert_file_key,
    upsert_user,
)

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

def load_users():
    users = {}
    try:
        users = list_users()
    except Exception as e:
        print(f"SQLite load users error: {e}")

    if supabase is not None:
        try:
            response = supabase.table('users').select('*').execute()
            for user in response.data:
                username = user['username']
                password_hash = user['password_hash']
                users[username] = {"password": password_hash}
                try:
                    upsert_user(username, password_hash)
                except Exception as e:
                    print(f"Failed to mirror Supabase user to SQLite: {e}")
            return users
        except Exception as e:
            print(f"Supabase load error: {e}")

    return users
    

def load_database_from_supabase():
    if supabase is None:
        return
    try:
        print("Syncing database from Supabase...")
        # 1. Sync Files
        files_res = supabase.table('files').select('*').execute()
        for f in files_res.data:
            from db import upsert_file
            upsert_file(f['owner_username'], f['stored_name'], f['original_name'], f['folder'], f['size_bytes'], f['mime_type'], f['encrypted_path'], f['b2_key'], f['encryption_version'])
        
        # 2. Sync File Keys
        keys_res = supabase.table('file_keys_sync').select('*').execute()
        for k in keys_res.data:
            from db import get_file, upsert_file_key
            row = get_file(k['owner_username'], k['stored_name'], k['folder'])
            if row:
                upsert_file_key(row['id'], k['username'], k['encrypted_file_key'], k['access_role'])
                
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
        
def derive_key(username,password):
    return scrypt(password.encode(),username.encode(),32,N=2**14,r=8,p=1)

def encrypt_file(input_path, key, output_path, chunk_size=1024*1024*4):  # 4MB chunks
    cipher = AES.new(key, AES.MODE_GCM)
    nonce = cipher.nonce
    with open(input_path, "rb") as fin, open(output_path, "wb") as fout:
        fout.write(nonce) 
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            fout.write(cipher.encrypt(chunk))
        tag = cipher.digest()
        fout.write(tag)

def generate_user_keypair(password):
    """Generate an RSA keypair and encrypt the private key with the user's password."""
    private_key = RSA.generate(2048)
    private_pem = private_key.export_key(
        passphrase=password,
        pkcs=8,
        protection="scryptAndAES128-CBC",
    ).decode()
    public_pem = private_key.publickey().export_key().decode()
    return public_pem, private_pem

def ensure_user_e2ee_keys(username, password):
    """Create missing E2EE key material for a user and return their database row."""
    user = get_user(username)
    if user and user["public_key"] and user["encrypted_private_key"]:
        return user

    public_key, encrypted_private_key = generate_user_keypair(password)
    update_user_keys(username, public_key, encrypted_private_key, "rsa-pem-passphrase")
    return get_user(username)

def unlock_private_key(username, password):
    user = ensure_user_e2ee_keys(username, password)
    return RSA.import_key(user["encrypted_private_key"], passphrase=password)

def encrypt_file_key_for_user(file_key, username):
    user = get_user(username)
    if not user or not user["public_key"]:
        raise ValueError(f"Missing public key for {username}")
    public_key = RSA.import_key(user["public_key"])
    encrypted = PKCS1_OAEP.new(public_key).encrypt(file_key)
    return base64.b64encode(encrypted).decode()

def decrypt_file_key_for_user(encrypted_file_key, username, password):
    private_key = unlock_private_key(username, password)
    encrypted = base64.b64decode(encrypted_file_key)
    return PKCS1_OAEP.new(private_key).decrypt(encrypted)

def derive_share_secret_key(token, secret):
    return scrypt(secret.encode(), token.encode(), 32, N=2**14, r=8, p=1)

def encrypt_file_key_for_share(file_key, token, secret):
    encrypted = encrypt_bytes_for_storage(file_key, derive_share_secret_key(token, secret))
    return base64.b64encode(encrypted).decode()

def decrypt_file_key_for_share(encrypted_share_key, token, secret):
    encrypted = base64.b64decode(encrypted_share_key)
    return decrypt_bytes(encrypted, derive_share_secret_key(token, secret))

def encrypt_bytes_for_storage(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext = cipher.encrypt(plaintext)
    return cipher.nonce + ciphertext + cipher.digest()

def parse_share_expiry(value, timezone_offset_minutes=None):
    if not value:
        return None
    expires_at = datetime.fromisoformat(value)
    if expires_at.tzinfo is None:
        offset = int(timezone_offset_minutes or 0)
        expires_at = expires_at.replace(tzinfo=timezone(timedelta(minutes=-offset)))
    return expires_at.astimezone(timezone.utc).isoformat()

def share_is_expired(expires_at):
    if not expires_at:
        return False
    return datetime.fromisoformat(expires_at) <= datetime.now(timezone.utc)

def get_file_key_for_current_user(username, password, stored_name, folder=''):
    file_row = get_file(username, stored_name, folder)
    if not file_row:
        return None
    key_row = get_file_key(file_row["id"], username)
    if not key_row:
        return None
    return decrypt_file_key_for_user(key_row["encrypted_file_key"], username, password)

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

def move_files_helper(username, files_list, current_folder, target_folder):
    """Helper to move files between folders"""
    user_folder = os.path.join(users_dir, username)
    
    source_dec_dir = os.path.join(user_folder, "decrypted", current_folder) if current_folder else os.path.join(user_folder, "decrypted")
    target_dec_dir = os.path.join(user_folder, "decrypted", target_folder) if target_folder else os.path.join(user_folder, "decrypted")
    source_enc_dir = os.path.join(user_folder, "encrypted", current_folder) if current_folder else os.path.join(user_folder, "encrypted")
    target_enc_dir = os.path.join(user_folder, "encrypted", target_folder) if target_folder else os.path.join(user_folder, "encrypted")
    
    os.makedirs(target_enc_dir, exist_ok=True)
    
    for filename in files_list:
        # Move decrypted
        source_dec = os.path.join(source_dec_dir, filename)
        target_dec = os.path.join(target_dec_dir, filename)
        if os.path.exists(source_dec):
            shutil.move(source_dec, target_dec)
        
        # Move encrypted
        source_enc = os.path.join(source_enc_dir, filename + '.e')
        target_enc = os.path.join(target_enc_dir, filename + '.e')
        if os.path.exists(source_enc):
            shutil.move(source_enc, target_enc)
        
        db_move_file(username, filename, current_folder, target_folder)

def delete_files_helper(username, files_list, current_folder):
    """Helper to delete files from both locations"""
    user_folder = os.path.join(users_dir, username)
    enc_folder = os.path.join(user_folder, "encrypted", current_folder) if current_folder else os.path.join(user_folder, "encrypted")
    
    deleted_count = 0
    
    for filename in files_list:
        # Delete encrypted file locally
        enc_path = os.path.join(enc_folder, filename + '.e')
        if os.path.exists(enc_path):
            os.remove(enc_path)
            deleted_count += 1
        
        # Delete from B2
        if s3_client:
            b2_key = f"{username}/encrypted/"
            if current_folder:
                b2_key += f"{current_folder}/"
            b2_key += f"{filename}.e"
            b2_delete_object(b2_key)
            deleted_count += 1
        
        db_delete_file(username, filename, current_folder)
        
        # Remove cache
        for ext in ["_thumb.jpg.e", "_strip.jpg.e", "_grid.jpg.e", "_preview.mp4.e"]:
            cache_path = os.path.join(cache_dir, filename + ext)
            if os.path.exists(cache_path):
                os.remove(cache_path)
    
    return deleted_count

def get_user_path(username, filetype, folder=''):
    """Get user folder path with optional subfolder"""
    base = os.path.join(users_dir, username, filetype)
    return os.path.join(base, folder) if folder else base

def get_file_hash(username, original_filename):
    """Generate a unique hash for a file based on username and filename"""
    data = f"{username}:{original_filename}".encode()
    return hashlib.sha256(data).hexdigest()[:16]  # Use first 16 chars

def get_file_extension(filename):
    """Extract file extension"""
    if '.' in filename:
        return '.' + filename.rsplit('.', 1)[1]
    return ''

def is_hashed_filename(filename):
    """Return True for stored names like 16hex.ext."""
    name_without_ext = os.path.splitext(filename)[0]
    return re.fullmatch(r"[0-9a-f]{16}", name_without_ext or "") is not None

def decrypt_bytes(enc_data: bytes, key: bytes) -> bytes:
    """
    Decrypts bytes produced by encrypt_file (nonce + ciphertext + tag).
    Returns plaintext bytes or raises an exception on auth failure.
    """
    # small sanity checks
    if not enc_data or len(enc_data) < 32:
        raise ValueError("Encrypted data too short")

    nonce = enc_data[:16]
    tag = enc_data[-16:]
    ciphertext = enc_data[16:-16]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)
    cipher.verify(tag)  # will raise ValueError if auth fails
    return plaintext

def get_file_info_from_encrypted(username, enc_dir):
    """Get merged file info from local encrypted storage and optional object storage."""
    files_by_hash = {}
    
    user_folder = os.path.join(users_dir, username)
    base_enc = os.path.join(user_folder, "encrypted")
    current_folder = os.path.relpath(enc_dir, base_enc)
    if current_folder == '.' or current_folder == base_enc:
        current_folder = ''

    if os.path.exists(enc_dir):
        for enc_file in os.listdir(enc_dir):
            if not enc_file.endswith('.e'):
                continue
                
            file_path = os.path.join(enc_dir, enc_file)
            
            if not os.path.isfile(file_path):
                continue
            
            hashed_file = enc_file.replace('.e', '')
            
            file_row = get_file(username, hashed_file, current_folder)
            original_name = file_row["original_name"] if file_row else hashed_file
            
            file_stat = os.stat(file_path)
            
            files_by_hash[hashed_file] = {
                'hashed': hashed_file,
                'original': original_name,
                'size': file_stat.st_size,
                'modified': file_stat.st_mtime,
                'type': get_file_extension(original_name).lower(),
                'source': 'local'
            }
        
    if s3_client:
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
        try:
            response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
            for obj in response.get('Contents', []):
                key = obj['Key']
                if key.endswith('/'): continue
                enc_file = key.split('/')[-1]
                if not enc_file.endswith('.e'):
                    continue

                hashed_file = enc_file.replace('.e', '')
                
                file_row = get_file(username, hashed_file, current_folder)
                original_name = file_row["original_name"] if file_row else hashed_file

                files_by_hash.setdefault(hashed_file, {
                    'hashed': hashed_file,
                    'original': original_name,
                    'size': obj['Size'],
                    'modified': obj['LastModified'].timestamp(),
                    'type': get_file_extension(original_name).lower(),
                    'source': 'cloud'
                })
        except Exception as e:
            print(f"B2 list failed: {e}")
        
    return list(files_by_hash.values())

def sort_files(files_info, sort_by='name'):
    """Sort files based on criteria"""
    if sort_by == 'name':
        return sorted(files_info, key=lambda x: x['original'].lower())
    elif sort_by == 'date':
        return sorted(files_info, key=lambda x: x['modified'], reverse=True)
    elif sort_by == 'size':
        return sorted(files_info, key=lambda x: x['size'], reverse=True)
    elif sort_by == 'type':
        return sorted(files_info, key=lambda x: (x['type'], x['original'].lower()))
    return files_info

def format_file_size(size_bytes):
    """Convert bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"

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

def get_user_storage_usage(username, limit_bytes=USER_STORAGE_LIMIT_BYTES):
    """Get recursive encrypted storage usage for one user, merging local and B2 copies."""
    files_by_key = _list_local_user_storage(username)
    for rel_path, size in _list_b2_user_storage(username).items():
        files_by_key.setdefault(rel_path, size)

    return _build_usage_payload(sum(files_by_key.values()), len(files_by_key), limit_bytes)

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

def get_egress_usage(username=None):
    """Get bucket egress observed by this app for the current UTC day."""
    FREE_EGRESS_BYTES = 1 * 1024 * 1024 * 1024
    total_bytes, rows = db_get_transfer_usage(username)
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
def sync_local_to_b2():
    """
    Sync all local encrypted files and cache previews to B2.
    Uploads anything that exists locally but is missing from the bucket.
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

                    # Check if already exists in B2
                    if b2_key in existing_b2_keys:
                        skipped += 1  # Already exists
                    else:
                        # Not in B2 — upload it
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

            if b2_key in existing_b2_keys:
                skipped += 1
            else:
                try:
                    s3_client.upload_file(local_path, B2_BUCKET_NAME, b2_key)
                    uploaded += 1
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


#===============================================ADMIN====================================================

