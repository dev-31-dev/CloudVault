import os
import shutil
import re
import hashlib
import threading
import secrets
import base64
from flask import render_template, url_for, redirect, request, session, make_response, flash
from werkzeug.security import generate_password_hash, check_password_hash

from config import app, users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME, ADMIN_USER, ADMIN_PASSWORD
from db import (
    create_share_link,
    delete_files_in_folder,
    delete_user as db_delete_user,
    get_file,
    get_file_by_id,
    get_share_link,
    increment_share_counter,
    init_db,
    list_share_links,
    record_share_event,
    record_transfer_event,
    revoke_share_link,
)
from utils import *
from utils import sync_local_to_b2, get_bucket_usage, get_user_sync_status, sync_user_to_b2, push_single_file_to_b2, pull_single_file_from_b2, delete_single_file_from_b2

init_db()
try:
    from utils import load_database_from_supabase
    load_database_from_supabase()
except Exception as e:
    print(f"Failed to load db from supabase on startup: {e}")

def is_admin():
    return session.get("username") == ADMIN_USER

def save_client_preview(index, hashed_name):
    preview = request.files.get(f"preview_{index}")
    preview_kind = request.form.get(f"preview_kind_{index}")
    suffixes = {
        "image": "_thumb.jpg.e",
        "video": "_strip.jpg.e",
    }

    if not preview or preview_kind not in suffixes:
        return

    temp_path = os.path.join(cache_dir, f"{hashed_name}_{preview_kind}.upload.jpg")
    encrypted_name = hashed_name + suffixes[preview_kind]
    encrypted_path = os.path.join(cache_dir, encrypted_name)

    try:
        os.makedirs(cache_dir, exist_ok=True)
        preview.save(temp_path)
        cache_key = derive_key("cache", "vault")
        encrypt_file(temp_path, cache_key, encrypted_path)
        upload_cache_to_b2(encrypted_name)
        print(f"Saved client-generated preview: {encrypted_name}")
    except Exception as e:
        print(f"Client preview save failed for {hashed_name}: {e}")
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass

def parse_optional_positive_int(value):
    if value is None or str(value).strip() == "":
        return None
    parsed = int(value)
    return parsed if parsed > 0 else None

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

def validate_share_access(token, secret, counter_name):
    share = get_share_link(token)
    if not share or share["revoked"]:
        return None, None, "Share link not found or revoked", 404
    if share_is_expired(share["expires_at"]):
        return None, None, "Share link expired", 410
    if counter_name == "view_count" and share["max_views"] is not None and share["view_count"] >= share["max_views"]:
        return None, None, "Share link visit limit reached", 410
    if not secret:
        return None, None, "Missing share key", 403

    file_row = get_file_by_id(share["file_id"])
    if not file_row:
        return None, None, "Shared file not found", 404

    try:
        file_key = decrypt_file_key_for_share(share["encrypted_share_key"], token, secret)
    except Exception:
        return None, None, "Invalid share key", 403

    return share, (file_row, file_key), None, None

def make_shared_file_response(file_row, file_key, as_attachment=False):
    enc_bytes, source = get_encrypted_file_bytes(file_row)
    if enc_bytes is None:
        return "File not found", 404, source, 0

    try:
        decrypted = decrypt_bytes(enc_bytes, file_key)
    except Exception as e:
        print(f"Shared decrypt failed for {file_row['stored_name']}: {e}")
        return "Error decrypting file", 500, source, len(enc_bytes)

    original_name = file_row["original_name"]
    mime = get_mime_type(original_name)
    rv = make_response(decrypted)
    rv.headers['Content-Type'] = 'application/octet-stream' if as_attachment else mime
    rv.headers['Content-Length'] = str(len(decrypted))
    if as_attachment:
        rv.headers['Content-Disposition'] = f'attachment; filename="{original_name}"'
    else:
        rv.headers['Accept-Ranges'] = 'bytes'
    return rv, 200, source, len(enc_bytes)

def load_shared_file_payload(file_row, file_key):
    enc_bytes, source = get_encrypted_file_bytes(file_row)
    if enc_bytes is None:
        return None, None, source, 0, "File not found", 404

    try:
        decrypted = decrypt_bytes(enc_bytes, file_key)
    except Exception as e:
        print(f"Shared decrypt failed for {file_row['stored_name']}: {e}")
        return None, None, source, len(enc_bytes), "Error decrypting file", 500

    return decrypted, get_mime_type(file_row["original_name"]), source, len(enc_bytes), None, None

@app.route("/admin/panel",methods=['GET'])
def admin_panel():
    if not is_admin():
        return redirect(url_for("login_user"))
    users = load_users()
    active_user = session.get("username", None)
    bucket_usage = get_bucket_usage()
    storage_usage = get_all_users_storage_usage(users)
    egress_usage = get_egress_usage() if s3_client else None
    return render_template("admin_panel.html", users=users, active_user=active_user,
                           bucket_usage=bucket_usage, storage_usage=storage_usage,
                           egress_usage=egress_usage)

@app.route("/admin/shutdown",methods=['POST'])
def admin_shutdown():
    if not is_admin():
        return redirect(url_for('login_user'))
    shutdown_func=request.environ.get("werkzeug.server.shutdown")
    if shutdown_func is None:
        return "Server not running with Werkzeug (can't shut down this way)."
    shutdown_func()
    return "Server is shutting down"

@app.route("/admin/force_shutdown", methods=["POST"])
def admin_force_shutdown():
    if not is_admin():
        return redirect(url_for("login_user"))
    os._exit(0)

@app.route("/admin/remove_user", methods=["POST"])
def admin_remove_user():
    if not is_admin():
        return redirect(url_for("login_user"))
    username = request.form.get("username")
    user_folder = os.path.join(users_dir, username)
    users = load_users()
    if username in users:
        users.pop(username)
        save_users(users)
        db_delete_user(username)
        if supabase is not None:
            try:
                supabase.table('users').delete().eq('username', username).execute()
            except Exception as e:
                print(f"Failed to delete from Supabase: {e}")
                
        if os.path.exists(user_folder):
            shutil.rmtree(user_folder)
    return redirect(url_for("admin_panel"))

@app.route("/admin/sync_b2", methods=["POST"])
def admin_sync_b2():
    if not is_admin():
        return redirect(url_for("login_user"))
    result = sync_local_to_b2()
    # Show result as a simple page
    return (
        f"<h2>Sync Complete</h2>"
        f"<p>Uploaded: {result.get('uploaded', 0)}</p>"
        f"<p>Already in bucket: {result.get('skipped', 0)}</p>"
        f"<p>Errors: {result.get('errors', 0)}</p>"
        f"<a href='/admin/panel'>Back to Admin Panel</a>"
    )

#===============================================LOGIN======================================================#
@app.route('/register', methods=['GET','POST'])
def register_user():
    if request.method=='POST':
        users=load_users()
        username=request.form.get("username")
        password=request.form.get("password")
        if username==ADMIN_USER:
            return render_template("register.html",error="This username is reserved")
        if username in users:
            return render_template("register.html",error="Username already exists")
            
        hashed_pw = generate_password_hash(password)
        users[username]={"password": hashed_pw}
        save_users(users)
        ensure_user_e2ee_keys(username, password)
        
        if supabase is not None:
            try:
                supabase.table('users').insert({
                    'username': username,
                    'password_hash': hashed_pw
                }).execute()
            except Exception as e:
                print(f"Failed to insert to Supabase: {e}")
                
        user_folder=os.path.join(users_dir,username)
        os.makedirs(os.path.join(user_folder,"encrypted"), exist_ok=True)
        os.makedirs(os.path.join(user_folder,"decrypted"), exist_ok=True)
        return redirect(url_for("login_user"))
    return render_template('register.html')

@app.route('/',methods=['GET','POST'])
@app.route('/login',methods=['GET','POST'])
def login_user():
    users=load_users()
    if request.method=='GET':
        return render_template('login.html')
    if request.method=='POST':
        username = request.form.get("username")
        password = request.form.get("password")
        if username==ADMIN_USER and password==ADMIN_PASSWORD:
            session.clear()
            session['username']=ADMIN_USER
            return redirect(url_for('admin_panel'))
        if username in users and check_password_hash(users[username]["password"],password):
            session['username']=username
            session['password']=password
            key=derive_key(username,password)
            user_folder=os.path.join(users_dir,username)
            enc_dir=os.path.join(user_folder,"encrypted")
            dec_dir=os.path.join(user_folder,"decrypted")
            os.makedirs(enc_dir,exist_ok=True)
            os.makedirs(dec_dir,exist_ok=True)
            verify_and_cleanup_on_login(username, key, users_dir)
            ensure_user_e2ee_keys(username, password)
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html',error="Invalid username or password")

@app.route('/dashboard',methods=['GET','POST'])
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username=session['username']
    
    user_folder=os.path.join(users_dir,username)
    enc_dir=os.path.join(user_folder,"encrypted")
    dec_dir=os.path.join(user_folder,"decrypted")
    os.makedirs(user_folder,exist_ok=True)
    os.makedirs(enc_dir,exist_ok=True)
    os.makedirs(dec_dir,exist_ok=True)  #For error security if folders go missing
    os.makedirs(cache_dir,exist_ok=True)
    current_folder = request.args.get('folder', '')
    
    if current_folder:
        enc_dir = os.path.join(enc_dir, current_folder)
        dec_dir = os.path.join(dec_dir, current_folder)
        if not os.path.exists(enc_dir):
            os.makedirs(enc_dir, exist_ok=True)
        if not os.path.exists(dec_dir):
            os.makedirs(dec_dir, exist_ok=True)
            
    if request.method=='POST':
        if 'create_folder' in request.form:
            folder_name = request.form.get('folder_name', '').strip()
            if folder_name:
                folder_path = os.path.join(enc_dir, folder_name)
                if not os.path.exists(folder_path):
                    os.makedirs(folder_path, exist_ok=True)
            return redirect(url_for('dashboard', folder=current_folder))
        
        files=request.files.getlist('files')
        storage_usage = get_user_storage_usage(username)
        upload_delta = get_upload_storage_delta(username, files, current_folder)
        if storage_usage['used_bytes'] + upload_delta > storage_usage['limit_bytes']:
            flash(
                f"Upload blocked: this would exceed your {storage_usage['limit']} storage limit. "
                f"You have {storage_usage['remaining']} remaining."
            )
            return redirect(url_for('dashboard', folder=current_folder))

        for index, file in enumerate(files):
            if file and file.filename:
                file_hash = get_file_hash(username, file.filename)
                file_ext = get_file_extension(file.filename)
                hashed_name = file_hash + file_ext
                
                dec_filepath = os.path.join(dec_dir, hashed_name)
                file.save(dec_filepath)
                enc_filepath = os.path.join(enc_dir, hashed_name + '.e')
                file_key = get_random_bytes(32)
                encrypt_file(dec_filepath, file_key, enc_filepath)
                os.remove(dec_filepath)

                b2_key = None
                if s3_client:
                    b2_key = f"{username}/encrypted"
                    if current_folder:
                        b2_key += f"/{current_folder}"
                    b2_key += f"/{hashed_name}.e"
                    try:
                        s3_client.upload_file(enc_filepath, B2_BUCKET_NAME, b2_key)
                        print(f"Uploaded {file.filename} to B2 (local copy kept).")
                    except Exception as e:
                        print(f"B2 upload failed for {file.filename}: {e}")
                        

                save_e2ee_file_record(username, hashed_name, file.filename, current_folder,
                                      enc_filepath, b2_key, file_key)
                save_client_preview(index, hashed_name)
                
        return redirect(url_for('dashboard', folder=current_folder))
    
    files_info = get_file_info_from_encrypted(username, enc_dir)
    folders = set()
    if s3_client:
        prefix = f"{username}/encrypted/"
        if current_folder:
            prefix += f"{current_folder}/"
        try:
            response = s3_client.list_objects_v2(Bucket=B2_BUCKET_NAME, Prefix=prefix, Delimiter='/')
            for prefix_obj in response.get('CommonPrefixes', []):
                folder_name = prefix_obj['Prefix'].rstrip('/').split('/')[-1]
                folders.add(folder_name)
        except Exception as e:
            print(f"B2 folders failed: {e}")
    if os.path.exists(enc_dir):
        for item in os.listdir(enc_dir):
            item_path = os.path.join(enc_dir, item)
            if os.path.isdir(item_path):
                folders.add(item)
    folders = sorted(folders)
    sort_by = request.args.get('sort', 'name')
    files_info = sort_files(files_info, sort_by)
    for file in files_info:
        file['size_formatted'] = format_file_size(file['size'])

    file_count, total_size = get_folder_stats(username, enc_dir)
    storage_usage = get_user_storage_usage(username)
    egress_usage = get_egress_usage(username) if s3_client else None
    shares_by_file = {}
    for share in list_share_links(username):
        share_data = dict(share)
        if share_data.get("url_secret"):
            share_data["share_url"] = url_for(
                'shared_file',
                token=share_data["token"],
                key=share_data["url_secret"],
                _external=True,
            )
        else:
            share_data["share_url"] = ""
        key = (share_data["folder"] or "", share_data["stored_name"])
        shares_by_file.setdefault(key, []).append(share_data)

    for file in files_info:
        file_shares = shares_by_file.get((current_folder or "", file["hashed"]), [])
        file["share"] = next((share for share in file_shares if not share["revoked"]), None)

    active_share_links = [share for shares in shares_by_file.values() for share in shares if not share["revoked"]]

    cloud_status = get_user_sync_status(username)

    return render_template('dashboard.html', username=username, files=files_info, folders=folders,
                          current_folder=current_folder,
                          sort_by=sort_by, file_count=file_count, total_size=total_size,
                          storage_usage=storage_usage, egress_usage=egress_usage,
                          share_links=active_share_links, cloud_status=cloud_status)


@app.route('/move_file/<filename>', methods=['POST'])
def move_file(filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))
    
    current_folder = request.form.get('current_folder', '')
    target_folder = request.form.get('target_folder', '')
    
    move_files_helper(session['username'], [filename], current_folder, target_folder)
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/share/create/<filename>', methods=['POST'])
def create_file_share(filename):
    if 'username' not in session:
        return redirect(url_for('login_user'))

    username = session['username']
    folder = request.form.get('folder', '')
    file_row = get_file(username, filename, folder)
    if not file_row:
        flash("Could not create share link: file metadata was not found.")
        return redirect(url_for('dashboard', folder=folder))

    try:
        expires_at = parse_share_expiry(
            request.form.get('expires_at', '').strip(),
            request.form.get('timezone_offset'),
        )
        if expires_at and share_is_expired(expires_at):
            flash("Choose a future expiry time for the share link.")
            return redirect(url_for('dashboard', folder=folder))

        max_visits = parse_optional_positive_int(request.form.get('max_visits'))
        file_key = get_file_key_for_current_user(username, session.get('password', ''), filename, folder)
        if file_key is None:
            flash("Could not create share link: file key was not found.")
            return redirect(url_for('dashboard', folder=folder))

        token = secrets.token_urlsafe(24)
        secret = secrets.token_urlsafe(32)
        encrypted_share_key = encrypt_file_key_for_share(file_key, token, secret)
        create_share_link(file_row["id"], username, token, secret, encrypted_share_key,
                          expires_at, max_visits)

        share_url = url_for('shared_file', token=token, key=secret, _external=True)
        flash("Share link created.")
    except ValueError:
        flash("Share link was not created because one of the limits was invalid.")
    except Exception as e:
        print(f"Share link creation failed: {e}")
        flash("Share link could not be created.")

    return redirect(url_for('dashboard', folder=folder))

@app.route('/share/revoke/<token>', methods=['POST'])
def revoke_file_share(token):
    if 'username' not in session:
        return redirect(url_for('login_user'))

    current_folder = request.form.get('current_folder', '')
    revoke_share_link(token, session['username'])
    flash("Share link revoked.")
    return redirect(url_for('dashboard', folder=current_folder))

@app.route('/share/<token>')
def shared_file(token):
    secret = request.args.get('key', '')
    share, payload, error, status = validate_share_access(token, secret, "view_count")
    if error:
        return error, status

    file_row, file_key = payload
    decrypted, mime, source, bytes_transferred, error_message, error_status = load_shared_file_payload(file_row, file_key)
    if error_message:
        return error_message, error_status

    increment_share_counter(token, "view_count")
    if source == "bucket":
        record_transfer_event(file_row["owner_username"], "share_view", "bucket", bytes_transferred)
    record_share_event(
        share["id"],
        "view",
        hashlib.sha256((request.remote_addr or "").encode()).hexdigest(),
        bytes_transferred if source == "bucket" else 0,
    )
    download_url = url_for('shared_file_download', token=token, key=secret)
    inline_url = None
    if mime.startswith(("image/", "video/", "audio/")):
        inline_url = f"data:{mime};base64,{base64.b64encode(decrypted).decode()}"
    return render_template(
        "shared_file.html",
        file=file_row,
        share=share,
        view_count=share["view_count"] + 1,
        download_url=download_url,
        inline_url=inline_url,
        mime=mime,
    )

@app.route('/share/<token>/download')
def shared_file_download(token):
    secret = request.args.get('key', '')
    share, payload, error, status = validate_share_access(token, secret, "download_count")
    if error:
        return error, status

    file_row, file_key = payload
    increment_share_counter(token, "download_count")
    response, status_code, source, bytes_transferred = make_shared_file_response(file_row, file_key, as_attachment=True)
    if source == "bucket":
        record_transfer_event(file_row["owner_username"], "share_download", "bucket", bytes_transferred)
    record_share_event(
        share["id"],
        "download",
        hashlib.sha256((request.remote_addr or "").encode()).hexdigest(),
        bytes_transferred if source == "bucket" else 0,
    )
    return response, status_code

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
    if os.path.exists(enc_path):
        with open(enc_path, 'rb') as f:
            enc_bytes = f.read()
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
            except Exception as e:
                print(f"B2 download failed: {e}")
                enc_bytes = None
    
    if enc_bytes is None:
        return "File not found", 404

    file_row = get_file(username, filename, folder)
    original_name = file_row["original_name"] if file_row else filename

    password = session.get('password', '')
    key = get_file_key_for_current_user(username, password, filename, folder)
    if key is None:
        key = derive_key(username, password)
    try:
        decrypted = decrypt_bytes(enc_bytes, key)
        
        rv = make_response(decrypted)
        rv.headers['Content-Type'] = 'application/octet-stream'
        rv.headers['Content-Disposition'] = f'attachment; filename="{original_name}"'
        rv.headers['Content-Length'] = str(len(decrypted))
        return rv
        
    except Exception as e:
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
    if os.path.exists(enc_path):
        with open(enc_path, 'rb') as f:
            enc_bytes = f.read()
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
            except Exception as e:
                print(f"B2 download failed: {e}")
                enc_bytes = None
    
    if enc_bytes is None:
        return "File not found", 404
    
    # Decrypt on-demand to memory and stream
    password = session.get('password', '')
    key = get_file_key_for_current_user(username, password, filename, folder)
    if key is None:
        key = derive_key(username, password)
    
    try:
        decrypted = decrypt_bytes(enc_bytes, key)
        
        # Determine mime type
        file_row = get_file(username, filename, folder)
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

@app.route('/logout')
def logout():
    if 'username' in session:
        username=session['username']
        
        if username == ADMIN_USER:
            session.clear()
            return redirect(url_for('login_user'))
        
        user_folder = os.path.join(users_dir, username)
        dec_dir = os.path.join(user_folder, "decrypted")
        
        if os.path.exists(dec_dir):
            for root, dirs, files in os.walk(dec_dir, topdown=False):
                for file in files:
                    try:
                        os.remove(os.path.join(root, file))
                    except:
                        pass
                for dir in dirs:
                    try:
                        os.rmdir(os.path.join(root, dir))
                    except:
                        pass
        
        session.clear()
    return redirect(url_for('login_user'))

#=======================================================CLOUD MANAGEMENT===============================================================
@app.route('/cloud/sync', methods=['POST'])
def cloud_sync():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']
    result = sync_user_to_b2(username)
    flash(f"Cloud sync complete: {result.get('uploaded', 0)} uploaded, {result.get('skipped', 0)} already synced, {result.get('errors', 0)} errors.")
    return redirect(url_for('dashboard', tab='cloud'))

@app.route('/cloud/push', methods=['POST'])
def cloud_push():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    rel_key = request.form.get('rel_key', '')
    if not rel_key:
        flash("No file specified.")
        return redirect(url_for('dashboard', tab='cloud'))
    success, msg = push_single_file_to_b2(session['username'], rel_key)
    flash(msg)
    return redirect(url_for('dashboard', tab='cloud'))

@app.route('/cloud/pull', methods=['POST'])
def cloud_pull():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    rel_key = request.form.get('rel_key', '')
    if not rel_key:
        flash("No file specified.")
        return redirect(url_for('dashboard', tab='cloud'))
    success, msg = pull_single_file_from_b2(session['username'], rel_key)
    flash(msg)
    return redirect(url_for('dashboard', tab='cloud'))

@app.route('/cloud/delete_cloud', methods=['POST'])
def cloud_delete():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    rel_key = request.form.get('rel_key', '')
    if not rel_key:
        flash("No file specified.")
        return redirect(url_for('dashboard', tab='cloud'))
    success, msg = delete_single_file_from_b2(session['username'], rel_key)
    flash(msg)
    return redirect(url_for('dashboard', tab='cloud'))

#=======================================================CACHE PREVIEW SERVING=========================================================
@app.route("/cache/<filename>")
def serve_cached_preview(filename):
    if "username" not in session:
        return redirect(url_for("login_user"))

    key = derive_key("cache", "vault")

    target = None
    mime = None
    
    # Define possible preview files
    possible_previews = [
        (filename + "_thumb.jpg.e", "image/jpeg"),
        (filename + "_strip.jpg.e", "image/jpeg"),
        (filename + "_grid.jpg.e", "image/jpeg"),
        (filename + "_preview.mp4.e", "video/mp4")
    ]
    
    for cache_file, preview_mime in possible_previews:
        # Check local first
        local_path = os.path.join(cache_dir, cache_file)
        if os.path.exists(local_path):
            target = local_path
            mime = preview_mime
            break
        # Try B2
        elif s3_client:
            if download_cache_from_b2(cache_file):
                target = local_path
                mime = preview_mime
                break
    
    if not target:
        print(f"Cache not found for: {filename}")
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

# Auto-sync local files to B2 on startup (works with Gunicorn)
if s3_client and not os.environ.get('WERKZEUG_RUN_MAIN'):
    def bg_sync():
        print("Running startup sync to B2 in background...")
        try:
            result = sync_local_to_b2()
            print(f"Startup sync: {result.get('uploaded', 0)} new files pushed, {result.get('skipped', 0)} already synced.")
        except Exception as e:
            print(f"Startup sync failed: {e}")
    
    t = threading.Thread(target=bg_sync, daemon=True)
    t.start()

if __name__ == "__main__":
    app.run(debug=True,host="0.0.0.0",port=5000)
