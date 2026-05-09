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

    # share_links_sync stores owner_username/stored_name/folder directly
    file_row = get_file(share["owner_username"], share["stored_name"], share.get("folder") or "")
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
        screenshot_prevention = request.form.get('screenshot_prevention') == '1'

        file_key = get_file_key_for_current_user(username, session.get('password', ''), filename, folder)
        if file_key is None:
            flash("Could not create share link: file key was not found.")
            return redirect(url_for('dashboard', folder=folder))

        token = secrets.token_urlsafe(24)
        if screenshot_prevention:
            token += '_sp'
        secret = secrets.token_urlsafe(32)
        encrypted_share_key = encrypt_file_key_for_share(file_key, token, secret)

        # Pass owner_username/stored_name/folder directly (no file_id needed)
        create_share_link(username, filename, folder or "", token, secret,
                          encrypted_share_key, expires_at, max_visits)

        share_url = url_for('shared_file', token=token, key=secret, _external=True)
        flash("Share link created. Copy it from the Shared section.")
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

    viewer_label = session.get('username', 'anonymous')
    return render_template(
        "viewer.html",
        filename=None,
        folder=None,
        share_token=token,
        share_secret=secret,
        session_username=viewer_label
    )


@app.route('/api/share_auth/<token>', methods=['GET', 'OPTIONS'])
def api_share_auth(token):
    if request.method == 'OPTIONS':
        response = make_response()
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add("Access-Control-Allow-Headers", "Content-Type,Authorization")
        response.headers.add("Access-Control-Allow-Methods", "GET,OPTIONS")
        return response

    secret = request.args.get('key', '')
    share, payload, error, status = validate_share_access(token, secret, "view_count")
    if error:
        return jsonify({"error": error}), status

    file_row, file_key = payload
    file_row = dict(file_row)

    if not file_row.get("b2_key") or not s3_client:
        return jsonify({"error": "File not in cloud storage"}), 404

    try:
        presigned_url = s3_client.generate_presigned_url(
            'get_object',
            Params={'Bucket': B2_BUCKET_NAME, 'Key': file_row['b2_key']},
            ExpiresIn=3600
        )
    except Exception:
        return jsonify({"error": "B2 presigned URL failed"}), 500

    hex_key = file_key.hex()
    original_name = file_row["original_name"]
    from app.services.file_ops import get_mime_type
    mime = get_mime_type(original_name)

    increment_share_counter(token, "view_count")

    response = jsonify({
        "url": presigned_url,
        "key": hex_key,
        "mime": mime,
        "original_name": original_name
    })
    response.headers.add("Access-Control-Allow-Origin", "*")
    return response


@app.route('/share/<token>/download')
def shared_file_download(token):
    secret = request.args.get('key', '')
    share, payload, error, status = validate_share_access(token, secret, "download_count")
    if error:
        return error, status

    file_row, file_key = payload
    increment_share_counter(token, "download_count")
    response, status_code, source, bytes_transferred = make_shared_file_response(file_row, file_key, as_attachment=True)
    return response, status_code
