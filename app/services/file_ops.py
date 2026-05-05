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
from config import users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME, USER_STORAGE_LIMIT_BYTES, TOTAL_STORAGE_LIMIT_BYTES
from app.models import *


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

def format_file_size(size_bytes):
    """Convert bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"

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

def parse_optional_positive_int(value):
    if value is None or str(value).strip() == "":
        return None
    parsed = int(value)
    return parsed if parsed > 0 else None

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

