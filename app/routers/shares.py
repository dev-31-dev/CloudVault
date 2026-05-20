"""
Routes for managing and accessing shared file links.
"""
from __future__ import annotations

import secrets
from typing import Optional

from fastapi import APIRouter, Form, Request
from urllib.parse import quote

from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse

import config
from app.core.dependencies import run_sync
from app.core.security import flash, get_flashed_messages, require_login
from app.core.templates import templates

router = APIRouter()

# Get details of a share link using its token
def _get_share(token):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import get_share_link
    else:
        from app.models.shares import get_share_link
    return get_share_link(token)

# Get metadata for a specific file
def _get_file(username, stored_name, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import get_file
    else:
        from app.models.files import get_file
    return get_file(username, stored_name, folder)

# Retrieve the encryption key for a file for a specific user
def _get_file_key_for_user(username, password, filename, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import get_file_key_for_current_user
    else:
        from app.services.misc import get_file_key_for_current_user
    return get_file_key_for_current_user(username, password, filename, folder)

# Decrypt a file key that was shared via a link
def _decrypt_share_key(enc_key, token, secret):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import decrypt_file_key_for_share
    else:
        from app.services.crypto import decrypt_file_key_for_share
    return decrypt_file_key_for_share(enc_key, token, secret)

# Encrypt a file key for a new share link
def _encrypt_key_for_share(file_key, token, secret):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import encrypt_file_key_for_share
    else:
        from app.services.crypto import encrypt_file_key_for_share
    return encrypt_file_key_for_share(file_key, token, secret)

# Save a new share link record in the database
def _create_share(username, filename, folder, token, secret, enc_key, expires_at, max_visits):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import create_share_link
    else:
        from app.models.shares import create_share_link
    return create_share_link(username, filename, folder, token, secret, enc_key, expires_at, max_visits)

# Revoke an active share link
def _revoke_share(token, username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import revoke_share_link
    else:
        from app.models.shares import revoke_share_link
    return revoke_share_link(token, username)

# Increment usage counters for a share link
def _increment_counter(token, counter):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import increment_share_counter
    else:
        from app.models.shares import increment_share_counter
    return increment_share_counter(token, counter)

# Get the MIME type for a file
def _get_mime(name):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_mime_type
    else:
        from app.services.file_ops import get_mime_type
    return get_mime_type(name)

# Parse a human-readable expiry string into a timestamp
def _parse_expiry(value, tz_offset):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import parse_share_expiry
    else:
        from app.services.file_ops import parse_share_expiry
    return parse_share_expiry(value, tz_offset)

# Check if a share link has expired
def _share_expired(expires_at):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import share_is_expired
    else:
        from app.services.file_ops import share_is_expired
    return share_is_expired(expires_at)

# Parse an optional string as a positive integer
def _parse_int(value):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import parse_optional_positive_int
    else:
        from app.services.file_ops import parse_optional_positive_int
    return parse_optional_positive_int(value)

# List all share links created by a user
def _list_shares(username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import list_share_links
    else:
        from app.models.shares import list_share_links
    return list_share_links(username)

# Internal helper to validate a share token and secret
async def _validate_share(token: str, secret: str, counter: str):
    if getattr(config, 'LOCAL_MODE', False):
        return None, None, "Sharing is disabled in LOCAL_MODE", 403

    share = await run_sync(_get_share, token)
    if not share or share.get("revoked"):
        return None, None, "Share link not found or revoked", 404

    expired = await run_sync(_share_expired, share.get("expires_at"))
    if expired:
        return None, None, "Share link expired", 410

    if counter in ("view_count", "stream"):
        max_v = share.get("max_views")
        vc = share.get("view_count", 0) or 0
        if max_v is not None and vc >= max_v:
            return None, None, "Share link visit limit reached", 410

    if not secret:
        return None, None, "Missing share key", 403

    file_row = await run_sync(
        _get_file, share["owner_username"], share["stored_name"], share.get("folder") or ""
    )
    if not file_row:
        return None, None, "Shared file not found", 404

    try:
        file_key = await run_sync(_decrypt_share_key, share["encrypted_share_key"], token, secret)
    except Exception:
        return None, None, "Invalid share key", 403

    return share, (file_row, file_key), None, None

# Create a public share link for a file
@router.post("/share/create/{filename}")
async def create_file_share(
    request: Request,
    filename: str,
    folder: str = Form(""),
    expires_at: str = Form(""),
    timezone_offset: Optional[str] = Form(None),
    max_visits: Optional[str] = Form(None),
    screenshot_prevention: str = Form("0"),
):
    redir = require_login(request)
    if redir:
        return redir

    if getattr(config, 'LOCAL_MODE', False):
        flash(request, "Sharing is disabled in offline mode.")
        return RedirectResponse(url=f"/dashboard?folder={folder}", status_code=302)

    username = request.session["username"]
    password = request.session.get("password", "")

    file_row = await run_sync(_get_file, username, filename, folder)
    if not file_row:
        flash(request, "Could not create share link: file metadata was not found.")
        return RedirectResponse(url=f"/dashboard?folder={folder}", status_code=302)

    try:
        exp = await run_sync(_parse_expiry, expires_at.strip(), timezone_offset)
        if exp and await run_sync(_share_expired, exp):
            flash(request, "Choose a future expiry time for the share link.")
            return RedirectResponse(url=f"/dashboard?folder={folder}", status_code=302)

        max_v = await run_sync(_parse_int, max_visits)
        file_key = await run_sync(_get_file_key_for_user, username, password, filename, folder)
        if file_key is None:
            flash(request, "Could not create share link: file key was not found.")
            return RedirectResponse(url=f"/dashboard?folder={folder}", status_code=302)

        token = secrets.token_urlsafe(24)
        if screenshot_prevention == "1":
            token += "_sp"
        secret = secrets.token_urlsafe(32)
        enc_key = await run_sync(_encrypt_key_for_share, file_key, token, secret)
        await run_sync(_create_share, username, filename, folder or "", token, secret, enc_key, exp, max_v)
        flash(request, "Share link created. Copy it from the Shared section.")

    except ValueError:
        flash(request, "Share link was not created because one of the limits was invalid.")
    except Exception as exc:
        print(f"Share link creation failed: {exc}")
        flash(request, "Share link could not be created.")

    return RedirectResponse(url=f"/dashboard?folder={folder}", status_code=302)

# Deactivate an existing share link
@router.post("/share/revoke/{token}")
async def revoke_file_share(request: Request, token: str):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    await run_sync(_revoke_share, token, request.session["username"])
    flash(request, "Share link revoked.")
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Load and decrypt the manifest for a chunked file share
def _sync_chunked_manifest(owner_username: str, folder: str, stored_name: str, manifest_key: str, file_key: bytes):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import decrypt_manifest, fetch_encrypted_manifest
    else:
        from app.services.chunked_storage import decrypt_manifest, fetch_encrypted_manifest
    enc_m = fetch_encrypted_manifest(owner_username, folder, stored_name, manifest_key)
    return decrypt_manifest(enc_m, file_key)

# Build browser-direct playback metadata with presigned B2 chunk URLs
def _build_direct_playback_payload(owner_username: str, folder: str, stored_name: str, manifest: dict):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import chunk_b2_key
    else:
        from app.services.chunked_storage import chunk_b2_key
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_presigned_get_url_for_key
    else:
        from app.services.storage import get_presigned_get_url_for_key

    chunks = []
    for idx in range(int(manifest["chunk_count"])):
        key = chunk_b2_key(owner_username, folder or "", stored_name, idx)
        url = get_presigned_get_url_for_key(key, config.PRESIGNED_URL_EXPIRES_SECONDS)
        if not url:
            raise RuntimeError("direct_chunk_url_failed")
        chunks.append({"index": idx, "url": url})
    return chunks

# Stream a shared file for public playback or viewing
@router.get("/share/{token}/stream", name="share_stream_media")
async def shared_media_stream(request: Request, token: str, key: str = ""):
    share, payload, error, status = await _validate_share(token, key, "stream")
    if error:
        return Response(error, status_code=status)

    file_row, file_key = payload
    file_row = dict(file_row)

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import prepare_chunked_byte_stream
    else:
        from app.services.chunked_storage import prepare_chunked_byte_stream

    mime = await run_sync(_get_mime, file_row["original_name"])
    range_header = request.headers.get("Range")

    if not file_row.get("manifest_key"):
        return Response("File not found or missing metadata", status_code=404)
    try:
        manifest = await run_sync(
            _sync_chunked_manifest,
            file_row["owner_username"],
            file_row.get("folder") or "",
            file_row["stored_name"],
            file_row["manifest_key"],
            file_key,
        )
    except Exception:
        return Response("Error loading encrypted manifest", status_code=500)

    try:
        status_code, hdrs, body_it = prepare_chunked_byte_stream(
            username=file_row["owner_username"],
            folder=file_row.get("folder") or "",
            stored_name=file_row["stored_name"],
            manifest=manifest,
            file_key=file_key,
            range_header=range_header,
            media_type=mime,
            attachment_filename=None,
        )
    except ValueError as ve:
        if ve.args and ve.args[0] == "range_not_satisfiable":
            return Response(
                "Requested Range Not Satisfiable",
                status_code=416,
                headers={"Content-Range": f"bytes */{int(manifest['plaintext_size'])}"},
            )
        return Response("Bad range", status_code=400)

    return StreamingResponse(body_it, status_code=status_code, headers=hdrs)

# Display the public landing page for a shared file
@router.get("/share/{token}", name="shared_file", response_class=HTMLResponse)
async def shared_file(request: Request, token: str, key: str = ""):
    share, payload, error, status = await _validate_share(token, key, "view_count")
    if error:
        return Response(error, status_code=status)

    viewer_label = request.session.get("username", "anonymous")
    return templates.TemplateResponse(
        "viewer.html",
        {
            "request": request,
            "filename": None,
            "folder": None,
            "share_token": token,
            "share_secret": key,
            "session_username": viewer_label,
        },
    )

# Provide authentication and metadata for a shared link's client-side viewer
@router.get("/api/share_auth/{token}")
async def api_share_auth(request: Request, token: str, key: str = ""):
    import json
    share, payload, error, status = await _validate_share(token, key, "view_count")
    if error:
        return Response(
            json.dumps({"error": error}),
            status_code=status,
            media_type="application/json",
            headers={"Access-Control-Allow-Origin": "*"},
        )

    file_row, file_key = payload
    file_row = dict(file_row)

    if not file_row.get("manifest_key") or not config.B2_KEY_ID:
        return Response(
            json.dumps({"error": "File not in cloud storage"}),
            status_code=404,
            media_type="application/json",
        )

    await run_sync(_increment_counter, token, "view_count")
    mime = await run_sync(_get_mime, file_row["original_name"])

    stream_url = str(request.url_for("share_stream_media", token=token))
    stream_url = f"{stream_url}?key={quote(key)}"
    return Response(
        json.dumps({
            "chunked": True,
            "stream_url": stream_url,
            "key": file_key.hex(),
            "mime": mime,
            "original_name": file_row["original_name"],
        }),
        media_type="application/json",
        headers={"Access-Control-Allow-Origin": "*"},
    )

# Handle direct file download from a public share link
@router.get("/share/{token}/download")
async def shared_file_download(request: Request, token: str, key: str = ""):
    share, payload, error, status = await _validate_share(token, key, "download_count")
    if error:
        return Response(error, status_code=status)

    file_row, file_key = payload
    await run_sync(_increment_counter, token, "download_count")

    file_row = dict(file_row)
    original_name = file_row["original_name"]

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import prepare_chunked_byte_stream
    else:
        from app.services.chunked_storage import prepare_chunked_byte_stream

    if not file_row.get("manifest_key"):
        return Response("File not found or missing metadata", status_code=404)
    try:
        manifest = await run_sync(
            _sync_chunked_manifest,
            file_row["owner_username"],
            file_row.get("folder") or "",
            file_row["stored_name"],
            file_row["manifest_key"],
            file_key,
        )
        status_code, hdrs, body_it = prepare_chunked_byte_stream(
            username=file_row["owner_username"],
            folder=file_row.get("folder") or "",
            stored_name=file_row["stored_name"],
            manifest=manifest,
            file_key=file_key,
            range_header=None,
            media_type="application/octet-stream",
            attachment_filename=original_name,
        )
    except Exception:
        return Response("Error preparing download", status_code=500)

    return StreamingResponse(body_it, status_code=status_code, headers=hdrs)
