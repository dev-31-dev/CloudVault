import os
import json
import shutil
import hashlib
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt

from config import users_dir, json_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME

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
    if supabase is not None:
        try:
            response = supabase.table('users').select('*').execute()
            users_dict = {}
            for user in response.data:
                users_dict[user['username']] = {"password": user['password_hash']}
            return users_dict
        except Exception as e:
            print(f"Supabase load error: {e}")
            
    if not os.path.exists(json_dir):
        return {}
    with open(json_dir,"r") as f:
        return json.load(f)
    
def save_users(users):
    with open(json_dir,"w") as f:
        json.dump(users,f,indent=2)
        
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
    
    mapping = load_file_mapping(username)
    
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
        
        # Update mapping
        old_key = os.path.join(current_folder, filename).replace('\\', '/') if current_folder else filename
        new_key = os.path.join(target_folder, filename).replace('\\', '/') if target_folder else filename
        
        if old_key in mapping:
            mapping[new_key] = mapping.pop(old_key)
    
    save_file_mapping(username, mapping)

def delete_files_helper(username, files_list, current_folder):
    """Helper to delete files from both locations"""
    user_folder = os.path.join(users_dir, username)
    enc_folder = os.path.join(user_folder, "encrypted", current_folder) if current_folder else os.path.join(user_folder, "encrypted")
    
    mapping = load_file_mapping(username)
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
        
        # Update mapping
        mapping_key = os.path.join(current_folder, filename).replace('\\', '/') if current_folder else filename
        mapping.pop(mapping_key, None)
        
        # Remove cache
        for ext in ["_thumb.jpg.e", "_strip.jpg.e", "_grid.jpg.e", "_preview.mp4.e"]:
            cache_path = os.path.join(cache_dir, filename + ext)
            if os.path.exists(cache_path):
                os.remove(cache_path)
    
    save_file_mapping(username, mapping)
    return deleted_count

def get_user_path(username, filetype, folder=''):
    """Get user folder path with optional subfolder"""
    base = os.path.join(users_dir, username, filetype)
    return os.path.join(base, folder) if folder else base

def get_mapping_file(username):
    user_folder = os.path.join(users_dir, username)
    return os.path.join(user_folder, "file_mapping.json")

def load_file_mapping(username):
    mapping_file = get_mapping_file(username)
    if not os.path.exists(mapping_file):
        return {}
    try:
        with open(mapping_file, "r") as f:
            return json.load(f)
    except:
        return {}

def save_file_mapping(username, mapping):
    mapping_file = get_mapping_file(username)
    with open(mapping_file, "w") as f:
        json.dump(mapping, f, indent=2)

def get_file_hash(username, original_filename):
    """Generate a unique hash for a file based on username and filename"""
    data = f"{username}:{original_filename}".encode()
    return hashlib.sha256(data).hexdigest()[:16]  # Use first 16 chars

def get_file_extension(filename):
    """Extract file extension"""
    if '.' in filename:
        return '.' + filename.rsplit('.', 1)[1]
    return ''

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

def migrate_existing_files(username):
    """Migrate existing unhashed files to hashed format"""
    user_folder = os.path.join(users_dir, username)
    enc_dir = os.path.join(user_folder, "encrypted")
    dec_dir = os.path.join(user_folder, "decrypted")
    
    if not os.path.exists(enc_dir) and not os.path.exists(dec_dir):
        return
    
    mapping = load_file_mapping(username)
    needs_save = False
    
    # Check decrypted folder for unhashed files
    if os.path.exists(dec_dir):
        for filename in os.listdir(dec_dir):
            file_hash = get_file_hash(username, filename)
            file_ext = get_file_extension(filename)
            hashed_name = file_hash + file_ext
            
            # If file is not hashed yet (not in mapping)
            if hashed_name not in mapping:
                old_path = os.path.join(dec_dir, filename)
                new_path = os.path.join(dec_dir, hashed_name)
                
                # Rename the file
                if os.path.exists(old_path) and not os.path.exists(new_path):
                    os.rename(old_path, new_path)
                    mapping[hashed_name] = filename
                    needs_save = True
                    print(f"Migrated: {filename} -> {hashed_name}")
    
    # Check encrypted folder for unhashed files
    if os.path.exists(enc_dir):
        for filename in os.listdir(enc_dir):
            if not filename.endswith('.e'):
                continue
            
            original_name = filename[:-2]  # Remove .e extension
            file_hash = get_file_hash(username, original_name)
            file_ext = get_file_extension(original_name)
            hashed_name = file_hash + file_ext
            
            # If file is not hashed yet
            if hashed_name not in mapping:
                old_path = os.path.join(enc_dir, filename)
                new_path = os.path.join(enc_dir, hashed_name + '.e')
                
                # Rename the encrypted file
                if os.path.exists(old_path) and not os.path.exists(new_path):
                    os.rename(old_path, new_path)
                    mapping[hashed_name] = original_name
                    needs_save = True
                    print(f"Migrated encrypted: {filename} -> {hashed_name}.e")
    
    if needs_save:
        save_file_mapping(username, mapping)
def get_file_info_from_encrypted(username, enc_dir):
    """Get file info from encrypted directory"""
    mapping = load_file_mapping(username)
    files_info = []
    
    user_folder = os.path.join(users_dir, username)
    base_enc = os.path.join(user_folder, "encrypted")
    current_folder = os.path.relpath(enc_dir, base_enc)
    if current_folder == '.' or current_folder == base_enc:
        current_folder = ''
        
    if s3_client:
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
        try:
            from config import B2_BUCKET_NAME
            response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
            for obj in response.get('Contents', []):
                key = obj['Key']
                if key.endswith('/'): continue
                enc_file = key.split('/')[-1]
                hashed_file = enc_file.replace('.e', '')
                
                mapping_key = os.path.join(current_folder, hashed_file).replace('\\', '/') if current_folder else hashed_file
                original_name = mapping.get(mapping_key, mapping.get(hashed_file, hashed_file))
                
                files_info.append({
                    'hashed': hashed_file,
                    'original': original_name,
                    'size': obj['Size'],
                    'modified': obj['LastModified'].timestamp(),
                    'type': get_file_extension(original_name).lower()
                })
            return files_info
        except Exception as e:
            print(f"B2 list failed: {e}")
            
    if not os.path.exists(enc_dir):
        return files_info
    
    for enc_file in os.listdir(enc_dir):
        if not enc_file.endswith('.e'):
            continue
            
        file_path = os.path.join(enc_dir, enc_file)
        
        if not os.path.isfile(file_path):
            continue
        
        hashed_file = enc_file.replace('.e', '')
        
        try:
            if enc_dir != base_enc:
                folder_rel = os.path.relpath(enc_dir, base_enc)
                mapping_key = os.path.join(folder_rel, hashed_file).replace('\\', '/')
            else:
                mapping_key = hashed_file
            
            original_name = mapping.get(mapping_key, mapping.get(hashed_file, hashed_file))
        except:
            original_name = mapping.get(hashed_file, hashed_file)
        
        file_stat = os.stat(file_path)
        
        files_info.append({
            'hashed': hashed_file,
            'original': original_name,
            'size': file_stat.st_size,
            'modified': file_stat.st_mtime,
            'type': get_file_extension(original_name).lower()
        })
        
    return files_info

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
    total_size = 0
    file_count = 0
    
    # Check B2
    if s3_client:
        user_folder = os.path.join(users_dir, username)
        base_enc = os.path.join(user_folder, "encrypted")
        current_folder = os.path.relpath(enc_dir, base_enc)
        if current_folder == '.' or current_folder == base_enc:
            current_folder = ''
            
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
            
        try:
            response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
            for obj in response.get('Contents', []):
                if not obj['Key'].endswith('/'):
                    total_size += obj['Size']
                    file_count += 1
            
            # Format size
            size_str = "0.0 B"
            temp_size = total_size
            for unit in ['B', 'KB', 'MB', 'GB']:
                if temp_size < 1024:
                    size_str = f"{temp_size:.1f} {unit}"
                    break
                temp_size /= 1024
            else:
                size_str = f"{temp_size:.1f} TB"
                
            return file_count, size_str
        except:
            pass

    # Fallback to local
    if os.path.exists(enc_dir):
        for f in os.listdir(enc_dir):
            fp = os.path.join(enc_dir, f)
            if os.path.isfile(fp):
                total_size += os.path.getsize(fp)
                file_count += 1
                
    # Convert to human readable
    for unit in ['B', 'KB', 'MB', 'GB']:
        if total_size < 1024:
            return file_count, f"{total_size:.1f} {unit}"
        total_size /= 1024
    return file_count, f"{total_size:.1f} TB"
#===============================================ADMIN====================================================#
