"""
app/routers/shares.py

Share link routes: create, revoke, view, download, API auth.
"""
from __future__ import annotations

import secrets
from typing import Optional

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

import config
from app.core.dependencies import run_sync
from app.core.security import flash, get_flashed_messages, require_login
from app.core.templates import templates

router = APIRouter()

def _get_share(token):
    from app.models.shares import get_share_link
    return get_share_link(token)

def _get_file(username, stored_name, folder):
    from app.models.files import get_file
    return get_file(username, stored_name, folder)

def _get_file_key_for_user(username, password, filename, folder):
    from app.services.misc import get_file_key_for_current_user
    return get_file_key_for_current_user(username, password, filename, folder)

def _decrypt_share_key(enc_key, token, secret):
    from app.services.crypto import decrypt_file_key_for_share
    return decrypt_file_key_for_share(enc_key, token, secret)

def _encrypt_key_for_share(file_key, token, secret):
    from app.services.crypto import encrypt_file_key_for_share
    return encrypt_file_key_for_share(file_key, token, secret)

def _create_share(username, filename, folder, token, secret, enc_key, expires_at, max_visits):
    from app.models.shares import create_share_link
    return create_share_link(username, filename, folder, token, secret, enc_key, expires_at, max_visits)

def _revoke_share(token, username):
    from app.models.shares import revoke_share_link
    return revoke_share_link(token, username)

def _increment_counter(token, counter):
    from app.models.shares import increment_share_counter
    return increment_share_counter(token, counter)

def _get_enc_bytes(file_row):
    from app.services.storage import get_encrypted_file_bytes
    return get_encrypted_file_bytes(file_row)

def _decrypt(enc_bytes, key):
    from app.services.crypto import decrypt_bytes
    return decrypt_bytes(enc_bytes, key)

def _get_mime(name):
    from app.services.file_ops import get_mime_type
    return get_mime_type(name)

def _parse_expiry(value, tz_offset):
    from app.services.file_ops import parse_share_expiry
    return parse_share_expiry(value, tz_offset)

def _share_expired(expires_at):
    from app.services.file_ops import share_is_expired
    return share_is_expired(expires_at)

def _parse_int(value):
    from app.services.file_ops import parse_optional_positive_int
    return parse_optional_positive_int(value)

def _list_shares(username):
    from app.models.shares import list_share_links
    return list_share_links(username)

def _gen_presigned(b2_key):
    import config as _cfg
    if not _cfg.s3_client:
        return None
    try:
        return _cfg.s3_client.generate_presigned_url(
            "get_object",
            Params={"Bucket": _cfg.B2_BUCKET_NAME, "Key": b2_key},
            ExpiresIn=3600,
        )
    except Exception:
        return None

async def _validate_share(token: str, secret: str, counter: str):
    share = await run_sync(_get_share, token)
    if not share or share.get("revoked"):
        return None, None, "Share link not found or revoked", 404

    expired = await run_sync(_share_expired, share.get("expires_at"))
    if expired:
        return None, None, "Share link expired", 410

    if counter == "view_count":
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

    if not file_row.get("b2_key") or not config.B2_KEY_ID:
        return Response(
            json.dumps({"error": "File not in cloud storage"}),
            status_code=404,
            media_type="application/json",
        )

    presigned = await run_sync(_gen_presigned, file_row["b2_key"])
    if not presigned:
        return Response(
            json.dumps({"error": "B2 presigned URL failed"}),
            status_code=500,
            media_type="application/json",
        )

    await run_sync(_increment_counter, token, "view_count")
    mime = await run_sync(_get_mime, file_row["original_name"])

    return Response(
        json.dumps({
            "url": presigned,
            "key": file_key.hex(),
            "mime": mime,
            "original_name": file_row["original_name"],
        }),
        media_type="application/json",
        headers={"Access-Control-Allow-Origin": "*"},
    )

@router.get("/share/{token}/download")
async def shared_file_download(request: Request, token: str, key: str = ""):
    share, payload, error, status = await _validate_share(token, key, "download_count")
    if error:
        return Response(error, status_code=status)

    file_row, file_key = payload
    await run_sync(_increment_counter, token, "download_count")

    enc_bytes, source = await run_sync(_get_enc_bytes, file_row)
    if enc_bytes is None:
        return Response("File not found", status_code=404)

    decrypted = await run_sync(_decrypt, enc_bytes, file_key)
    original_name = file_row["original_name"]
    return Response(
        decrypted,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f'attachment; filename="{original_name}"',
            "Content-Length": str(len(decrypted)),
        },
    )
