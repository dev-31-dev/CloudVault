import os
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


def parse_supabase_ts(ts):
    """Robustly parse ISO timestamps from Supabase, handling varying sub-second precision."""
    if not ts:
        return time.time()
    ts = ts.replace('Z', '+00:00')
    # Normalize fractional seconds to exactly 6 digits if present
    if '.' in ts:
        base, rest = ts.split('.', 1)
        # Separate the fraction from the timezone offset (+ or -)
        import re
        m = re.split(r'([+-])', rest, maxsplit=1)
        frac = m[0]
        tz = "".join(m[1:]) if len(m) > 1 else ""
        normalized_frac = (frac + "000000")[:6]
        ts = f"{base}.{normalized_frac}{tz}"
    try:
        return datetime.fromisoformat(ts).timestamp()
    except Exception:
        return time.time()


@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']

    user_folder = os.path.join(users_dir, username)
    enc_dir = os.path.join(user_folder, "encrypted")
    dec_dir = os.path.join(user_folder, "decrypted")
    os.makedirs(user_folder, exist_ok=True)
    os.makedirs(enc_dir, exist_ok=True)
    os.makedirs(dec_dir, exist_ok=True)
    os.makedirs(cache_dir, exist_ok=True)
    current_folder = request.args.get('folder', '')

    if current_folder:
        enc_dir = os.path.join(enc_dir, current_folder)
        dec_dir = os.path.join(dec_dir, current_folder)
        if not os.path.exists(enc_dir):
            os.makedirs(enc_dir, exist_ok=True)
        if not os.path.exists(dec_dir):
            os.makedirs(dec_dir, exist_ok=True)

    if request.method == 'POST':
        if 'create_folder' in request.form:
            folder_name = request.form.get('folder_name', '').strip()
            if folder_name:
                folder_path = os.path.join(enc_dir, folder_name)
                if not os.path.exists(folder_path):
                    os.makedirs(folder_path, exist_ok=True)
            return redirect(url_for('dashboard', folder=current_folder))

        files = request.files.getlist('files')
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
                enc_upload_path = enc_filepath + '.uploading'
                file_key = get_random_bytes(32)
                encrypt_file(dec_filepath, file_key, enc_upload_path)
                os.remove(dec_filepath)

                b2_key = None
                if s3_client:
                    b2_key = f"{username}/encrypted"
                    if current_folder:
                        b2_key += f"/{current_folder}"
                    b2_key += f"/{hashed_name}.e"
                    try:
                        s3_client.upload_file(enc_upload_path, B2_BUCKET_NAME, b2_key)
                        print(f"Uploaded {file.filename} to B2 (local copy kept).")
                    except Exception as e:
                        print(f"B2 upload failed for {file.filename}: {e}")
                        if os.path.exists(enc_upload_path):
                            os.remove(enc_upload_path)
                        flash(f"Upload failed for {file.filename}: cloud storage upload failed.")
                        continue

                os.replace(enc_upload_path, enc_filepath)
                prev_ext = save_client_preview(index, hashed_name)
                save_e2ee_file_record(username, hashed_name, file.filename, current_folder,
                                      enc_filepath, b2_key, file_key, preview_ext=prev_ext)

        return redirect(url_for('dashboard', folder=current_folder))

    # --- Optimized Listing: Trust Supabase Metadata ---
    db_files = list_files(username, current_folder)
    files_info = []
    for f in db_files:
        files_info.append({
            'hashed': f['stored_name'],
            'original': f['original_name'],
            'size': f['size_bytes'],
            'modified': parse_supabase_ts(f['updated_at']),
            'type': os.path.splitext(f['original_name'])[1].lower(),
            'source': 'cloud' if f['b2_key'] else 'local',
            'preview_ext': f.get('preview_ext')
        })

    folders = set()
    # 1. Direct subfolders from local disk (if any)
    if os.path.exists(enc_dir):
        for item in os.listdir(enc_dir):
            if os.path.isdir(os.path.join(enc_dir, item)):
                folders.add(item)

    # 2. Direct subfolders from database (important for cloud-only files)
    # Search for all files owned by user whose folder starts with current_prefix
    current_prefix = (current_folder.strip("/") + "/") if current_folder else ""
    try:
        # We query for all folders the user has to find children
        res = supabase.table('files').select("folder").eq("owner_username", username).execute()
        for row in res.data:
            f_path = row['folder'].strip("/")
            if current_prefix:
                if f_path.startswith(current_prefix):
                    # Take the next segment after the prefix
                    sub = f_path[len(current_prefix):].split("/")[0]
                    if sub: folders.add(sub)
            else:
                if f_path:
                    # Take the first segment
                    sub = f_path.split("/")[0]
                    if sub: folders.add(sub)
    except Exception as e:
        print(f"Folder derivation error: {e}")

    folders = sorted(folders)
    sort_by = request.args.get('sort', 'name')
    files_info = sort_files(files_info, sort_by)
    for file in files_info:
        file['size_formatted'] = format_file_size(file['size'])

    file_count = len(files_info)
    total_size = sum(f['size'] for f in files_info)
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

    # Trash is not supported without a local SQLite database; always empty.
    cloud_library = {
        "folders": [],
        "images": [],
        "videos": [],
        "audio": [],
        "documents": [],
        "trash": [],
    }
    image_exts = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg"}
    video_exts = {".mp4", ".webm", ".mov", ".mkv", ".avi"}
    audio_exts = {".mp3", ".wav", ".ogg", ".m4a", ".flac"}
    folder_names = {}
    current_folder_clean = (current_folder or "").strip("/")
    current_prefix = f"{current_folder_clean}/" if current_folder_clean else ""

    for cloud_file in cloud_status.get("files", []):
        if not cloud_file.get("cloud_size"):
            continue
        folder_name = (cloud_file.get("folder") or "").strip("/")
        if current_folder_clean:
            if folder_name == current_folder_clean:
                is_current_file = True
            elif folder_name.startswith(current_prefix):
                is_current_file = False
                child_name = folder_name[len(current_prefix):].split("/")[0]
                folder_names[child_name] = f"{current_prefix}{child_name}".strip("/")
            else:
                continue
        else:
            is_current_file = folder_name == ""
            if folder_name:
                child_name = folder_name.split("/")[0]
                folder_names[child_name] = child_name

        if not is_current_file:
            continue

        ext = os.path.splitext(cloud_file.get("original_name") or cloud_file.get("filename") or "")[1].lower()
        if ext in image_exts:
            cloud_library["images"].append(cloud_file)
        elif ext in video_exts:
            cloud_library["videos"].append(cloud_file)
        elif ext in audio_exts:
            cloud_library["audio"].append(cloud_file)
        else:
            cloud_library["documents"].append(cloud_file)

    for folder in folders:
        folder_path = f"{current_prefix}{folder}".strip("/")
        folder_names.setdefault(folder, folder_path)

    cloud_library["folders"] = [
        {"name": name, "path": path}
        for name, path in sorted(folder_names.items())
    ]

    share_links_payload = []
    for share in active_share_links:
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
        share_links_payload.append(share_data)

    return render_template('dashboard.html', username=username, files=files_info, folders=folders,
                           current_folder=current_folder,
                           sort_by=sort_by, file_count=file_count, total_size=total_size,
                           storage_usage=storage_usage, egress_usage=egress_usage,
                           share_links=share_links_payload, cloud_status=cloud_status,
                           cloud_library=cloud_library)


# Routes /cloud/sync, /cloud/push, /cloud/pull, /cloud/delete_cloud have been
# removed because the app is deployed on Render.com where the local filesystem
# is ephemeral. All file storage goes directly to Backblaze B2 on upload.

@app.route('/cloud/file/delete', methods=['POST'])
def cloud_file_delete():
    """Permanently delete file(s) from B2 and Supabase metadata."""
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']
    filenames = request.form.getlist('filename') or request.form.getlist('selected_files')
    current_folder = request.form.get('current_folder', '')
    selected_folders = request.form.getlist('selected_folders')
    if filenames:
        for index, filename in enumerate(filenames):
            file_folder = selected_folders[index] if index < len(selected_folders) else current_folder
            delete_files_helper(username, [filename], file_folder)
        flash(f"Deleted {len(filenames)} file(s).")
    return redirect(url_for('dashboard', folder=current_folder))


@app.route('/cloud/file/rename', methods=['POST'])
def cloud_file_rename():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']
    filename = request.form.get('filename', '')
    current_folder = request.form.get('current_folder', '')
    new_name = request.form.get('new_name', '').strip()
    if filename and new_name:
        if supabase is not None:
            try:
                supabase.table('files').update({"original_name": new_name}).match({
                    "owner_username": username,
                    "folder": current_folder or "",
                    "stored_name": filename,
                }).execute()
                flash("File renamed.")
            except Exception as e:
                print(f"Supabase rename file error: {e}")
                flash("Rename failed.")
    return redirect(url_for('dashboard', folder=current_folder))


@app.route('/cloud/file/share', methods=['POST'])
def cloud_file_add_to_shared():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']
    filename = request.form.get('filename', '')
    current_folder = request.form.get('current_folder', '')
    file_row = get_file(username, filename, current_folder)
    if not file_row:
        flash("Could not add to shared: file metadata was not found.")
        return redirect(url_for('dashboard', folder=current_folder))

    existing_active = [
        share for share in list_share_links(username)
        if share["stored_name"] == filename
        and (share["folder"] or "") == (current_folder or "")
        and not share["revoked"]
    ]
    if existing_active:
        flash("File is already in Shared.")
        return redirect(url_for('dashboard', folder=current_folder))

    file_key = get_file_key_for_current_user(username, session.get('password', ''), filename, current_folder)
    if file_key is None:
        flash("Could not add to shared: file key was not found.")
        return redirect(url_for('dashboard', folder=current_folder))

    token = secrets.token_urlsafe(24)
    secret = secrets.token_urlsafe(32)
    encrypted_share_key = encrypt_file_key_for_share(file_key, token, secret)
    create_share_link(username, filename, current_folder or "", token, secret, encrypted_share_key)
    flash("File added to Shared.")
    return redirect(url_for('dashboard', folder=current_folder))


@app.route('/cloud/file/share_with_upload', methods=['POST'])
def cloud_file_share_with_upload():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    username = session['username']
    filename = request.form.get('filename', '')
    current_folder = request.form.get('current_folder', '')
    rel_key = f"{current_folder}/{filename}.e" if current_folder else f"{filename}.e"
    success, msg = push_single_file_to_b2(username, rel_key)
    if not success:
        flash(f"Upload to cloud failed: {msg}")
        return redirect(url_for('dashboard', folder=current_folder))
    b2_key = f"{username}/encrypted/{rel_key}"
    # Update b2_key in Supabase directly
    if supabase is not None:
        try:
            supabase.table('files').update({"b2_key": b2_key}).match({
                "owner_username": username,
                "folder": current_folder or "",
                "stored_name": filename,
            }).execute()
        except Exception as e:
            print(f"Supabase b2_key update error: {e}")
    return cloud_file_add_to_shared()


@app.route('/cloud/files/bulk_move', methods=['POST'])
def cloud_files_bulk_move():
    if 'username' not in session:
        return redirect(url_for('login_user'))
    current_folder = request.form.get('current_folder', '')
    target_folder = request.form.get('target_folder', '').strip("/")
    filenames = request.form.getlist('selected_files')
    selected_folders = request.form.getlist('selected_folders')
    if filenames:
        for index, filename in enumerate(filenames):
            source_folder = selected_folders[index] if index < len(selected_folders) else current_folder
            move_files_helper(session['username'], [filename], source_folder, target_folder)
        flash("Selected files moved.")
    return redirect(url_for('dashboard', folder=target_folder or current_folder))
