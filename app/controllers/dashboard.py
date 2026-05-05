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

