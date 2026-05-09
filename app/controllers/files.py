import os
import shutil
import secrets
import json
import re
import hashlib
import time
from datetime import datetime, timezone, timedelta
from flask import render_template, request, redirect, url_for, session, flash, send_file, make_response, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from config import app, ADMIN_USER, ADMIN_PASSWORD, cache_dir, users_dir, supabase, s3_client, B2_BUCKET_NAME, app_dir
from app.models import *
from app.services import *
from Crypto.Random import get_random_bytes

# In-memory set of filenames confirmed to have no cached preview.
# Prevents repeated B2 lookups for old files on every dashboard render.
# Cleared automatically on server restart (acceptable — Render restarts periodically).
_preview_miss_cache: set = set()

@app.route('/move_file/<filename>', methods=['POST'])
def move_file(filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    current_folder = request.form.get('current_folder', '')
    target_folder = request.form.get('target_folder', '')
    
    move_files_helper(session['username'], [filename], current_folder, target_folder)
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/delete_folder/<foldername>', methods=['POST'])
def delete_folder(foldername):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    username = session['username']
    current_folder = request.form.get('current_folder', '')
    
    # Delete from both locations
    for filetype in ["decrypted", "encrypted"]:
        folder_path = get_user_path(username, filetype, os.path.join(current_folder, foldername) if current_folder else foldername)
        if os.path.exists(folder_path):
            shutil.rmtree(folder_path)
    
    folder_prefix = (os.path.join(current_folder, foldername).replace('\\', '/') if current_folder else foldername) + '/'
    delete_files_in_folder(username, folder_prefix.rstrip('/'))
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/download/<filetype>/<filename>')
def download_file(filetype, filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))

    username = session['username']
    folder = request.args.get('folder', '')
    enc_dir = os.path.join(users_dir, username, "encrypted")
    if folder:
        enc_dir = os.path.join(enc_dir, folder)
    enc_path = os.path.join(enc_dir, filename + '.e')
    
    # Try local first, then B2
    enc_bytes = None
    enc_source = None
    if os.path.exists(enc_path):
        with open(enc_path, 'rb') as f:
            enc_bytes = f.read()
        enc_source = "local"
    elif s3_client:
        b2_key = f"{username}/encrypted/"
        if folder:
            b2_key += f"{folder}/"
        b2_key += f"{filename}.e"
        # Download directly to disk to avoid MemoryError and truncation
        if s3_client:
            try:
                os.makedirs(enc_dir, exist_ok=True)
                s3_client.download_file(B2_BUCKET_NAME, b2_key, enc_path)
                file_size = os.path.getsize(enc_path)
                record_transfer_event(username, "download", "bucket", file_size)
                print(f"Cached {filename} locally from B2.")
                with open(enc_path, 'rb') as f:
                    enc_bytes = f.read()
                enc_source = "bucket"
            except Exception as e:
                print(f"B2 download failed: {e}")
                enc_bytes = None
    
    if enc_bytes is None:
        return "File not found", 404

    password = session.get('password', '')
    key, file_row, key_error = get_file_key_with_decryption_log(
        username, password, filename, folder, enc_bytes, enc_source, "download"
    )
    original_name = file_row["original_name"] if file_row else filename
    if key_error:
        return "Error decrypting file", 500
    try:
        decrypted = decrypt_bytes(enc_bytes, key)
        
        rv = make_response(decrypted)
        rv.headers['Content-Type'] = 'application/octet-stream'
        rv.headers['Content-Disposition'] = f'attachment; filename="{original_name}"'
        rv.headers['Content-Length'] = str(len(decrypted))
        return rv
        
    except Exception as e:
        print(
            "DECRYPT_DIAG aes_gcm_decrypt_failed "
            f"operation=download username={username} stored_name={filename} folder={folder!r} "
            f"encrypted_bytes_len={len(enc_bytes)} db_size_bytes={file_row['size_bytes'] if file_row else None} "
            f"error={type(e).__name__}: {e}"
        )
        print(f"Error downloading file {filename}: {e}")
        return "Error decrypting file", 500

@app.route('/view/<filetype>/<filename>')
def view_file(filetype, filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    username = session['username']
    folder = request.args.get('folder', '')
    enc_dir = os.path.join(users_dir, username, "encrypted")
    if folder:
        enc_dir = os.path.join(enc_dir, folder)
    
    enc_path = os.path.join(enc_dir, filename + '.e')
    
    # Try local first, then B2
    enc_bytes = None
    enc_source = None
    if os.path.exists(enc_path):
        with open(enc_path, 'rb') as f:
            enc_bytes = f.read()
        enc_source = "local"
    elif s3_client:
        b2_key = f"{username}/encrypted/"
        if folder:
            b2_key += f"{folder}/"
        b2_key += f"{filename}.e"
        # Download directly to disk to avoid MemoryError and truncation
        if s3_client:
            try:
                os.makedirs(enc_dir, exist_ok=True)
                s3_client.download_file(B2_BUCKET_NAME, b2_key, enc_path)
                file_size = os.path.getsize(enc_path)
                record_transfer_event(username, "view", "bucket", file_size)
                print(f"Cached {filename} locally from B2.")
                with open(enc_path, 'rb') as f:
                    enc_bytes = f.read()
                enc_source = "bucket"
            except Exception as e:
                print(f"B2 download failed: {e}")
                enc_bytes = None
    
    if enc_bytes is None:
        return "File not found", 404
    
    # Decrypt on-demand to memory and stream
    password = session.get('password', '')
    key, file_row, key_error = get_file_key_with_decryption_log(
        username, password, filename, folder, enc_bytes, enc_source, "view"
    )
    if key_error:
        return "Error decrypting file", 500
    
    try:
        decrypted = decrypt_bytes(enc_bytes, key)
        
        # Determine mime type
        original_name = file_row["original_name"] if file_row else filename
        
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
        mime = mime_types.get(ext, 'application/octet-stream')
        
        # Support range requests for video streaming
        file_size = len(decrypted)
        range_header = request.headers.get('Range', None)
        
        if range_header:
            m = re.match(r'bytes=(\d*)-(\d*)', range_header)
            if m:
                start = int(m.group(1)) if m.group(1) else 0
                end = int(m.group(2)) if m.group(2) else file_size - 1
                if start >= file_size:
                    return make_response(("Requested Range Not Satisfiable", 416))
                end = min(end, file_size - 1)
                chunk = decrypted[start:end + 1]
                rv = make_response(chunk)
                rv.status_code = 206
                rv.headers['Content-Type'] = mime
                rv.headers['Content-Range'] = f'bytes {start}-{end}/{file_size}'
                rv.headers['Accept-Ranges'] = 'bytes'
                rv.headers['Content-Length'] = str(len(chunk))
                return rv
        
        rv = make_response(decrypted)
        rv.headers['Content-Type'] = mime
        rv.headers['Content-Length'] = str(file_size)
        rv.headers['Accept-Ranges'] = 'bytes'
        return rv
        
    except Exception as e:
        print(
            "DECRYPT_DIAG aes_gcm_decrypt_failed "
            f"operation=view username={username} stored_name={filename} folder={folder!r} "
            f"encrypted_bytes_len={len(enc_bytes)} db_size_bytes={file_row['size_bytes'] if file_row else None} "
            f"error={type(e).__name__}: {e}"
        )
        print(f"Error viewing file {filename}: {e}")
        return "Error decrypting file", 500

@app.route('/delete/<filetype>/<filename>', methods=['POST'])
def delete_file(filetype, filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    current_folder = request.form.get('current_folder', '')
    delete_files_helper(session['username'], [filename], current_folder)
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/delete_multiple', methods=['POST'])
def delete_multiple():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    current_folder = request.form.get('current_folder', '')
    selected_files = request.form.getlist('selected_files')
    
    deleted_count = delete_files_helper(session['username'], selected_files, current_folder)
    print(f"Deleted {deleted_count} files")
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/move_files_batch', methods=['POST'])
def move_files_batch():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    current_folder = request.form.get('current_folder', '')
    target_folder = request.form.get('target_folder', '')
    files = request.form.getlist('files[]')
    
    move_files_helper(session['username'], files, current_folder, target_folder)
    return redirect(url_for('dashboard', folder=current_folder))

@app.route("/cache/<filename>")
def serve_cached_preview(filename):
    if "username" not in session:
        return redirect(url_for("login_user"))

    ext = request.args.get('ext')
    
    # Skip the expensive B2 lookup immediately for filenames we already know have no preview.
    if filename in _preview_miss_cache and not ext:
        return "Cache not found", 404

    key = derive_key("cache", "vault")
    target = None
    mime = None

    if ext:
        possible_previews = [(filename + ext, "video/mp4" if "mp4" in ext else "image/jpeg")]
    else:
        possible_previews = [
            (filename + "_thumb.jpg.e", "image/jpeg"),
            (filename + "_strip.jpg.e", "image/jpeg"),
            (filename + "_grid.jpg.e",  "image/jpeg"),
            (filename + "_preview.mp4.e", "video/mp4"),
        ]

    for cache_file, preview_mime in possible_previews:
        local_path = os.path.join(cache_dir, cache_file)
        if os.path.exists(local_path):
            target = local_path
            mime = preview_mime
            break
        elif s3_client:
            if download_cache_from_b2(cache_file):
                target = local_path
                mime = preview_mime
                break

    if not target:
        # Record this miss so we don't hit B2 again until the server restarts.
        _preview_miss_cache.add(filename)
        return "Cache not found", 404
    
    # Generate ETag from file modification time + size for browser caching
    file_stat = os.stat(target)
    etag = hashlib.md5(f"{target}:{file_stat.st_mtime}:{file_stat.st_size}".encode()).hexdigest()
    
    # Check If-None-Match header - return 304 if browser already has this version
    if request.headers.get('If-None-Match') == etag:
        return make_response('', 304)
    
    try:
        with open(target, "rb") as f:
            enc_bytes = f.read()
        decrypted = decrypt_bytes(enc_bytes, key)  # returns bytes
    except Exception as e:
        print(f"Decrypt cache failed for {filename}:", e)
        import traceback
        traceback.print_exc()
        return "Error decrypting preview", 500
    
    file_size = len(decrypted)
    range_header = request.headers.get('Range', None)
    if range_header:
        # format: "bytes=start-end"
        m = re.match(r'bytes=(\d*)-(\d*)', range_header)
        if m:
            start = int(m.group(1)) if m.group(1) else 0
            end = int(m.group(2)) if m.group(2) else file_size - 1
            if start >= file_size:
                # invalid range
                return make_response(("Requested Range Not Satisfiable", 416))
            end = min(end, file_size - 1)
            chunk = decrypted[start:end + 1]
            rv = make_response(chunk)
            rv.status_code = 206
            rv.headers['Content-Type'] = mime
            rv.headers['Content-Range'] = f'bytes {start}-{end}/{file_size}'
            rv.headers['Accept-Ranges'] = 'bytes'
            rv.headers['Content-Length'] = str(len(chunk))
            rv.headers['Cache-Control'] = 'private, max-age=86400'
            rv.headers['ETag'] = etag
            return rv

    # no Range header -> send whole file
    rv = make_response(decrypted)
    rv.headers['Content-Type'] = mime
    rv.headers['Content-Length'] = str(file_size)
    rv.headers['Accept-Ranges'] = 'bytes'
    # Cache previews in browser for 24 hours - they rarely change
    rv.headers['Cache-Control'] = 'private, max-age=86400'
    rv.headers['ETag'] = etag
    return rv


@app.route('/api/file_auth/<filename>', methods=['GET', 'OPTIONS'])
def api_file_auth(filename):
    if request.method == 'OPTIONS':
        response = make_response()
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add("Access-Control-Allow-Headers", "Content-Type,Authorization")
        response.headers.add("Access-Control-Allow-Methods", "GET,OPTIONS")
        return response
    if 'username' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    username = session['username']
    password = session.get('password', '')
    folder = request.args.get('folder', '')
    
    # get_file_key_with_decryption_log requires misc
    from app.services.misc import get_file_key_with_decryption_log
    
    key, file_row, key_error = get_file_key_with_decryption_log(
        username, password, filename, folder, None, "bucket", "auth"
    )
    if key_error or not file_row:
        return jsonify({"error": "Error getting file key"}), 500
        
    file_row = dict(file_row)
        
    if not file_row.get("b2_key") or not s3_client:
        return jsonify({"error": "File not in cloud storage"}), 404
        
    try:
        presigned_url = s3_client.generate_presigned_url(
            'get_object',
            Params={'Bucket': B2_BUCKET_NAME, 'Key': file_row['b2_key']},
            ExpiresIn=3600
        )
    except Exception as e:
        return jsonify({"error": "B2 presigned URL failed"}), 500
        
    # Send hex key
    hex_key = key.hex()
    
    original_name = file_row["original_name"]
    from app.services.file_ops import get_mime_type
    mime = get_mime_type(original_name)
    
    response = jsonify({
        "url": presigned_url,
        "key": hex_key,
        "mime": mime,
        "original_name": original_name
    })
    response.headers.add("Access-Control-Allow-Origin", "*")
    return response

@app.route('/client_viewer/<filename>')
def client_viewer(filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    folder = request.args.get('folder', '')
    return render_template(
        'viewer.html',
        filename=filename,
        folder=folder,
        share_token=None,
        share_secret=None,
        session_username=session['username']
    )

