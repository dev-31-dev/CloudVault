import os
import shutil
import re
import hashlib
import threading
from flask import render_template, url_for, redirect, request, session, make_response
from werkzeug.security import generate_password_hash, check_password_hash

from config import app, users_dir, cache_dir, supabase, s3_client, B2_BUCKET_NAME, ADMIN_USER, ADMIN_PASSWORD
from utils import *
from utils import sync_local_to_b2, get_bucket_usage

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

@app.route("/admin/panel",methods=['GET'])
def admin_panel():
    if not is_admin():
        return redirect(url_for("login_user"))
    users = load_users()
    active_user = session.get("username", None)
    bucket_usage = get_bucket_usage()
    return render_template("admin_panel.html", users=users, active_user=active_user, bucket_usage=bucket_usage)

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
            migrate_existing_files(username)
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
        mapping = load_file_mapping(username)
        key = derive_key(username, session.get('password', ''))
        
        for index, file in enumerate(files):
            if file and file.filename:
                file_hash = get_file_hash(username, file.filename)
                file_ext = get_file_extension(file.filename)
                hashed_name = file_hash + file_ext
                
                dec_filepath = os.path.join(dec_dir, hashed_name)
                file.save(dec_filepath)
                enc_filepath = os.path.join(enc_dir, hashed_name + '.e')
                encrypt_file(dec_filepath, key, enc_filepath)
                os.remove(dec_filepath)
               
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
                        

                folder_key = hashed_name
                if current_folder:
                    folder_key = os.path.join(current_folder,hashed_name).replace('\\','/')
                mapping[folder_key] = file.filename
                save_client_preview(index, hashed_name)
                
        save_file_mapping(username,mapping)
        return redirect(url_for('dashboard', folder=current_folder))
    
    mapping = load_file_mapping(username)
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
    return render_template('dashboard.html', username=username, files=files_info, folders=folders,
                          current_folder=current_folder,
                          sort_by=sort_by, file_count=file_count, total_size=total_size)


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
    
    # Clean mapping
    mapping = load_file_mapping(username)
    folder_prefix = (os.path.join(current_folder, foldername).replace('\\', '/') if current_folder else foldername) + '/'
    
    for key in [k for k in mapping if k.startswith(folder_prefix)]:
        mapping.pop(key)
    
    save_file_mapping(username, mapping)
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
        enc_bytes = b2_download_bytes(b2_key)
        # Cache locally so future views are free and previews work
        if enc_bytes:
            os.makedirs(enc_dir, exist_ok=True)
            with open(enc_path, 'wb') as f:
                f.write(enc_bytes)
            print(f"Cached {filename} locally from B2.")
    
    if enc_bytes is None:
        return "File not found", 404

    mapping = load_file_mapping(username)
    mapping_key = os.path.join(folder, filename).replace('\\', '/') if folder else filename
    original_name = mapping.get(mapping_key, filename)

    key = derive_key(username, session.get('password', ''))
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
        enc_bytes = b2_download_bytes(b2_key)
        # Cache locally so future views are free and previews work
        if enc_bytes:
            os.makedirs(enc_dir, exist_ok=True)
            with open(enc_path, 'wb') as f:
                f.write(enc_bytes)
            print(f"Cached {filename} locally from B2.")
    
    if enc_bytes is None:
        return "File not found", 404
    
    # Decrypt on-demand to memory and stream
    key = derive_key(username, session.get('password', ''))
    
    try:
        decrypted = decrypt_bytes(enc_bytes, key)
        
        # Determine mime type
        mapping = load_file_mapping(username)
        mapping_key = os.path.join(folder, filename).replace('\\', '/') if folder else filename
        original_name = mapping.get(mapping_key, filename)
        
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
