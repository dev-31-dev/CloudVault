"""
Routes for the user dashboard and cloud file management.
"""
from __future__ import annotations

import os
import re
import secrets
import time
from datetime import datetime, timezone

import logging
import traceback

import aiofiles
from fastapi import APIRouter, File, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from Crypto.Random import get_random_bytes

import config
from app.core.dependencies import run_sync
from app.core.security import flash, get_flashed_messages, require_login
from app.core.templates import templates
if getattr(config, 'LOCAL_MODE', False):
    from app.offline.services.previews import save_preview_bytes
else:
    from app.services.previews import save_preview_bytes

router = APIRouter()

# Convert a Supabase timestamp string to a Unix timestamp
def _parse_supabase_ts(ts: str | None) -> float:
    if not ts:
        return time.time()
    ts = ts.replace("Z", "+00:00")
    if "." in ts:
        base, rest = ts.split(".", 1)
        m = re.split(r"([+-])", rest, maxsplit=1)
        frac = m[0]
        tz = "".join(m[1:]) if len(m) > 1 else ""
        ts = f"{base}.{(frac + '000000')[:6]}{tz}"
    try:
        return datetime.fromisoformat(ts).timestamp()
    except Exception:
        return time.time()

# List files for a specific user and folder
def _list_files(username, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import list_files
    else:
        from app.models.files import list_files
    return list_files(username, folder)

# List all share links for a user
def _list_share_links(username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import list_share_links
    else:
        from app.models.shares import list_share_links
    return list_share_links(username)

# Get storage usage information for a user
def _get_storage_usage(username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_user_storage_usage
    else:
        from app.services.storage import get_user_storage_usage
    return get_user_storage_usage(username)

# Get egress bandwidth usage for a user
def _get_egress(username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_egress_usage
    else:
        from app.services.storage import get_egress_usage
    return get_egress_usage(username)

# Sort a list of file information
def _sort_files(files_info, sort_by):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import sort_files
    else:
        from app.services.file_ops import sort_files
    return sort_files(files_info, sort_by)

# Format a file size in bytes into a human-readable string
def _format_size(size):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import format_file_size
    else:
        from app.services.file_ops import format_file_size
    return format_file_size(size)

# Calculate the storage delta for a list of files being uploaded
def _get_upload_delta(username, files, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_upload_storage_delta
    else:
        from app.services.storage import get_upload_storage_delta
    return get_upload_storage_delta(username, files, folder)

# Get the MIME type for a file based on its name
def _get_mime(name):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_mime_type
    else:
        from app.services.file_ops import get_mime_type
    return get_mime_type(name)

# Save an end-to-end encrypted file record to the database
def _save_e2ee_record(
    username,
    stored_name,
    original_name,
    folder,
    storage_prefix,
    manifest_key,
    preview_key,
    chunk_count,
    file_key,
    preview_ext=None,
    size_bytes_override=None,
):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import save_e2ee_file_record
    else:
        from app.services.misc import save_e2ee_file_record
    return save_e2ee_file_record(
        username,
        stored_name,
        original_name,
        folder,
        storage_prefix,
        manifest_key,
        preview_key,
        chunk_count,
        file_key,
        preview_ext=preview_ext,
        size_bytes_override=size_bytes_override,
    )

# Update a file display name in the active storage backend
def _rename_file_record(username, filename, folder, new_name):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import rename_file
    else:
        from app.models.files import rename_file
    return rename_file(username, filename, folder or "", new_name)

# Delete files from cloud storage and the database
def _delete_files(username, filenames, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import delete_files_helper
    else:
        from app.services.file_ops import delete_files_helper
    return delete_files_helper(username, filenames, folder)

def _delete_folder_complete(username, folder_path):
    import shutil
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import delete_b2_objects_with_prefix
    else:
        from app.services.chunked_storage import delete_b2_objects_with_prefix
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import delete_files_in_folder
    else:
        from app.models.files import delete_files_in_folder

    folder_path = (folder_path or "").strip("/")
    if not folder_path:
        return

    # Local delete
    user_folder = os.path.join(config.USERS_DIR, username)
    for ftype in ("encrypted", "decrypted"):
        p = os.path.join(user_folder, ftype, folder_path)
        if os.path.isdir(p):
            try:
                shutil.rmtree(p)
            except Exception:
                pass

    # B2 Delete
    if config.s3_client:
        b2_prefix = f"{username}/encrypted/{folder_path}/"
        delete_b2_objects_with_prefix(b2_prefix)

    # DB Delete
    delete_files_in_folder(username, folder_path)

# Move files from one folder to another
def _move_files(username, filenames, src_folder, tgt_folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import move_files_helper
    else:
        from app.services.file_ops import move_files_helper
    return move_files_helper(username, filenames, src_folder, tgt_folder)

# Retrieve the encryption key for a file for a specific user
def _get_file_key_for_user(username, password, filename, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import get_file_key_for_current_user
    else:
        from app.services.misc import get_file_key_for_current_user
    return get_file_key_for_current_user(username, password, filename, folder)

# Encrypt a file key for a new share link
def _encrypt_key_for_share(file_key, token, secret):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import encrypt_file_key_for_share
    else:
        from app.services.crypto import encrypt_file_key_for_share
    return encrypt_file_key_for_share(file_key, token, secret)

# Create a new share record in the database
def _create_share(username, filename, folder, token, secret, enc_key):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import create_share_link
    else:
        from app.models.shares import create_share_link
    return create_share_link(username, filename, folder, token, secret, enc_key)

# Get metadata for a specific file
def _get_file(username, filename, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import get_file
    else:
        from app.models.files import get_file
    return get_file(username, filename, folder)

# List all share links for a user
def _get_share_links_for_file(username):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.shares import list_share_links
    else:
        from app.models.shares import list_share_links
    return list_share_links(username)

# Query folders associated with a user in Supabase
def _supabase_query_folders(username):
    import config as _cfg
    if _cfg.supabase is None:
        return []
    res = _cfg.supabase.table("files").select("folder").eq("owner_username", username).execute()
    return res.data

# Display the main dashboard page
@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, folder: str = "", sort: str = "name"):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    current_folder = folder

    user_folder = os.path.join(config.USERS_DIR, username)
    enc_dir = os.path.join(user_folder, "encrypted", current_folder) if current_folder else os.path.join(user_folder, "encrypted")
    dec_dir = os.path.join(user_folder, "decrypted", current_folder) if current_folder else os.path.join(user_folder, "decrypted")
    os.makedirs(enc_dir, exist_ok=True)
    os.makedirs(dec_dir, exist_ok=True)

    import asyncio
    db_files, share_links_raw, storage_usage, folder_rows = await asyncio.gather(
        run_sync(_list_files, username, current_folder),
        run_sync(_list_share_links, username),
        run_sync(_get_storage_usage, username),
        run_sync(_supabase_query_folders, username),
    )
    egress_usage = await run_sync(_get_egress, username) if config.B2_BUCKET_NAME else None

    files_info = []
    for f in db_files:
        files_info.append({
            "filename": f["stored_name"],
            "original": f["original_name"],
            "size": f["size_bytes"],
            "modified": _parse_supabase_ts(f.get("updated_at")),
            "type": os.path.splitext(f["original_name"])[1].lower(),
            "source": "cloud" if f.get("manifest_key") else "local",
            "preview_ext": f.get("preview_ext"),
        })

    file_stored_names = {f["stored_name"] for f in db_files}
    folders: set[str] = set()
    base_enc = os.path.join(config.USERS_DIR, username, "encrypted")
    if os.path.exists(enc_dir):
        for item in os.listdir(enc_dir):
            item_path = os.path.join(enc_dir, item)
            if os.path.isdir(item_path):
                if item in file_stored_names or os.path.exists(os.path.join(item_path, "manifest.e")):
                    continue
                folders.add(item)

    current_prefix = (current_folder.strip("/") + "/") if current_folder else ""
    for row in (folder_rows or []):
        f_path = (row.get("folder") or "").strip("/")
        if current_prefix:
            if f_path.startswith(current_prefix):
                sub = f_path[len(current_prefix):].split("/")[0]
                if sub:
                    folders.add(sub)
        else:
            if f_path:
                sub = f_path.split("/")[0]
                if sub:
                    folders.add(sub)
    folders_sorted = sorted(folders)

    files_info = await run_sync(_sort_files, files_info, sort)
    for f in files_info:
        f["size_formatted"] = await run_sync(_format_size, f["size"])

    shares_by_file: dict = {}
    for share in share_links_raw:
        sd = dict(share)
        if sd.get("url_secret"):
            sd["share_url"] = str(request.url_for("shared_file", token=sd["token"])) + f"?key={sd['url_secret']}"
        else:
            sd["share_url"] = ""
        key = (sd.get("folder") or "", sd.get("stored_name") or "")
        shares_by_file.setdefault(key, []).append(sd)

    for f in files_info:
        file_shares = shares_by_file.get((current_folder or "", f["filename"]), [])
        f["share"] = next((s for s in file_shares if not s.get("revoked")), None)

    active_shares = [s for sl in shares_by_file.values() for s in sl if not s.get("revoked")]

    image_exts = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg"}
    video_exts = {".mp4", ".webm", ".mov", ".mkv", ".avi"}
    audio_exts = {".mp3", ".wav", ".ogg", ".m4a", ".flac"}
    cloud_library = {"folders": [], "images": [], "videos": [], "audio": [], "documents": []}
    folder_names: dict[str, str] = {}
    cc_clean = (current_folder or "").strip("/")
    cp2 = f"{cc_clean}/" if cc_clean else ""

    for f in files_info:
        ext = f["type"]
        entry = {
            "filename": f["filename"],
            "original_name": f["original"],
            "folder": current_folder or "",
            "size": f["size"],
            "size_formatted": f.get("size_formatted", ""),
            "source": f.get("source", "cloud"),
            "preview_ext": f.get("preview_ext"),
        }
        if ext in image_exts:
            cloud_library["images"].append(entry)
        elif ext in video_exts:
            cloud_library["videos"].append(entry)
        elif ext in audio_exts:
            cloud_library["audio"].append(entry)
        else:
            cloud_library["documents"].append(entry)

    for fn in folders_sorted:
        fp = f"{cp2}{fn}".strip("/")
        folder_names.setdefault(fn, fp)
    cloud_library["folders"] = [{"name": n, "path": p} for n, p in sorted(folder_names.items())]

    share_links_payload = []
    for share in active_shares:
        sd = dict(share)
        if sd.get("url_secret"):
            sd["share_url"] = str(request.url_for("shared_file", token=sd["token"])) + f"?key={sd['url_secret']}"
        else:
            sd["share_url"] = ""
        share_links_payload.append(sd)

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "username": username,
            "files": files_info,
            "folders": folders_sorted,
            "current_folder": current_folder,
            "sort_by": sort,
            "file_count": len(files_info),
            "total_size": sum(f["size"] for f in files_info),
            "storage_usage": storage_usage,
            "egress_usage": egress_usage,
            "share_links": share_links_payload,
            "cloud_library": cloud_library,
            "messages": get_flashed_messages(request),
        },
    )

# Handle file uploads and folder creation from the dashboard
@router.post("/dashboard")
async def dashboard_upload(
    request: Request,
    folder: str = Query(""),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    current_folder = folder

    user_folder = os.path.join(config.USERS_DIR, username)
    enc_dir = os.path.join(user_folder, "encrypted", current_folder) if current_folder else os.path.join(user_folder, "encrypted")
    dec_dir = os.path.join(user_folder, "decrypted", current_folder) if current_folder else os.path.join(user_folder, "decrypted")
    os.makedirs(enc_dir, exist_ok=True)
    os.makedirs(dec_dir, exist_ok=True)

    form = await request.form()

    if form.get("create_folder") is not None:
        folder_name_val = (form.get("folder_name") or "").strip()
        if folder_name_val:
            os.makedirs(os.path.join(enc_dir, folder_name_val), exist_ok=True)
            return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    file_items = form.getlist("files")
    real_files = [
        f for f in file_items
        if hasattr(f, "filename") and f.filename
    ]
    if not real_files:
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    raw_uid = form.get("upload_id")
    if raw_uid is not None and not isinstance(raw_uid, str):
        raw_uid = str(raw_uid)
    upload_id = raw_uid.strip() if isinstance(raw_uid, str) and raw_uid.strip() else None
    if upload_id:
        upload_id = re.sub(r"[^a-zA-Z0-9._-]", "", upload_id)[:80] or None

    storage_usage = await run_sync(_get_storage_usage, username)
    running_used = storage_usage["used_bytes"]
    limit_b = storage_usage["limit_bytes"]

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import (
            PLAIN_CHUNK_SIZE_DEFAULT,
            chunked_upload_session_abort,
            chunked_upload_session_add_plain_chunk,
            chunked_upload_session_create,
            chunked_upload_session_finalize,
        )
    else:
        from app.services.chunked_storage import (
            PLAIN_CHUNK_SIZE_DEFAULT,
            chunked_upload_session_abort,
            chunked_upload_session_add_plain_chunk,
            chunked_upload_session_create,
            chunked_upload_session_finalize,
        )
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_file_extension, get_file_hash
    else:
        from app.services.file_ops import get_file_extension, get_file_hash

    upload_log = logging.getLogger("upload.dashboard")

    def _quota_redirect(msg: str):
        flash(request, msg)
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    for index, upload in enumerate(real_files):
        await upload.seek(0)
        file_hash = get_file_hash(username, upload.filename)
        file_ext = get_file_extension(upload.filename)
        hashed_name = file_hash + file_ext
        ext_lower = file_ext.lower()

        file_key = get_random_bytes(32)
        upload_success = False

        if not getattr(config, 'LOCAL_MODE', False) and not (config.s3_client and config.B2_BUCKET_NAME):
            return JSONResponse(
                {"status": "error", "message": "Cloud storage not configured. V3 chunked upload requires B2."},
                status_code=500,
            )

        state = chunked_upload_session_create(
            username,
            current_folder or "",
            hashed_name,
            file_key,
            username,
            hashed_name,
            PLAIN_CHUNK_SIZE_DEFAULT,
        )
        try:
            while True:
                plain = await upload.read(PLAIN_CHUNK_SIZE_DEFAULT)
                if not plain:
                    break
                approx = len(plain) + 32
                if running_used + approx > limit_b:
                    chunked_upload_session_abort(state)
                    return _quota_redirect(
                        f"Upload blocked: would exceed your {storage_usage['limit']} storage limit."
                    )
                added = await run_sync(chunked_upload_session_add_plain_chunk, state, plain)
                running_used += added

            pt_total, man_key, man_sz = await run_sync(chunked_upload_session_finalize, state)
            running_used += man_sz
            upload_success = True

            upload_log.info(
                "upload_success event=chunked_complete username=%s file_id=%s "
                "plaintext_bytes=%s pid=%s",
                username,
                hashed_name,
                pt_total,
                os.getpid(),
            )
        except Exception as exc:
            chunked_upload_session_abort(state)
            upload_log.exception(
                "upload_failure event=chunked_upload username=%s file_id=%s pid=%s err=%s",
                username,
                hashed_name,
                os.getpid(),
                exc,
            )
            traceback.print_exc()
            return JSONResponse(
                {"status": "error", "message": f"Cloud upload failed: {exc}"},
                status_code=500,
            )

        prev_ext = None
        preview_part = form.get(f"preview_{index}")
        preview_kind = (form.get(f"preview_kind_{index}") or "").strip()

        if (
            hasattr(preview_part, "filename")
            and preview_part.filename
            and preview_kind in ("image", "video")
        ):
            pbytes = await preview_part.read()
            if pbytes:
                prev_ext = await run_sync(
                    save_preview_bytes, hashed_name, pbytes, preview_kind
                )

        if upload_success:
            await run_sync(
                _save_e2ee_record,
                username=username,
                stored_name=hashed_name,
                original_name=upload.filename,
                folder=current_folder,
                storage_prefix=state["prefix"],
                manifest_key=man_key,
                preview_key=None,
                chunk_count=state["chunk_idx"],
                file_key=file_key,
                preview_ext=prev_ext,
                size_bytes_override=pt_total,
            )

            upload_log.info(
                "upload_complete event=db_saved username=%s file_id=%s pid=%s",
                username,
                hashed_name,
                os.getpid(),
            )

    accept = request.headers.get("accept", "")
    x_req = request.headers.get("x-requested-with", "")
    if "application/json" in accept or x_req.lower() == "xmlhttprequest":
        return JSONResponse({"status": "done", "upload_id": upload_id})

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Handle file deletion requests
@router.post("/cloud/file/delete")
async def cloud_file_delete(
    request: Request,
    current_folder: str = Form(""),
    filename: list[str] = Form(default=[]),
    selected_files: list[str] = Form(default=[]),
    selected_folders: list[str] = Form(default=[]),
    selected_dirs: list[str] = Form(default=[]),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    filenames = filename or selected_files
    deleted_items = 0

    if filenames:
        for i, fn in enumerate(filenames):
            ff = selected_folders[i] if i < len(selected_folders) else current_folder
            await run_sync(_delete_files, username, [fn], ff)
            deleted_items += 1

    if selected_dirs:
        for d in selected_dirs:
            await run_sync(_delete_folder_complete, username, d)
            deleted_items += 1

    if deleted_items > 0:
        flash(request, f"Deleted {deleted_items} item(s).")

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Handle file renaming requests
@router.post("/cloud/file/rename")
async def cloud_file_rename(
    request: Request,
    current_folder: str = Form(""),
    filename: str = Form(""),
    new_name: str = Form(""),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    if filename and new_name.strip():
        await run_sync(_rename_file_record, username, filename, current_folder, new_name.strip())
        flash(request, "File renamed.")

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Add a file to shared links
@router.post("/cloud/file/share")
async def cloud_file_add_to_shared(
    request: Request,
    current_folder: str = Form(""),
    filename: str = Form(""),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    password = request.session.get("password", "")

    file_row = await run_sync(_get_file, username, filename, current_folder)
    if not file_row:
        flash(request, "Could not add to shared: file metadata was not found.")
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    existing = await run_sync(_list_share_links, username)
    active = [
        s for s in existing
        if s.get("stored_name") == filename
        and (s.get("folder") or "") == (current_folder or "")
        and not s.get("revoked")
    ]
    if active:
        flash(request, "File is already in Shared.")
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    file_key = await run_sync(_get_file_key_for_user, username, password, filename, current_folder)
    if file_key is None:
        flash(request, "Could not add to shared: file key was not found.")
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    token = secrets.token_urlsafe(24)
    secret = secrets.token_urlsafe(32)
    enc_share_key = await run_sync(_encrypt_key_for_share, file_key, token, secret)
    await run_sync(_create_share, username, filename, current_folder or "", token, secret, enc_share_key)
    flash(request, "File added to Shared.")
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Move multiple files to a new target folder
@router.post("/cloud/files/bulk_move")
async def cloud_files_bulk_move(
    request: Request,
    current_folder: str = Form(""),
    target_folder: str = Form(""),
    selected_files: list[str] = Form(default=[]),
    selected_folders: list[str] = Form(default=[]),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    target_folder = target_folder.strip("/")
    if selected_files:
        for i, fn in enumerate(selected_files):
            src = selected_folders[i] if i < len(selected_folders) else current_folder
            await run_sync(_move_files, username, [fn], src, target_folder)
        flash(request, "Selected files moved.")

    return RedirectResponse(url=f"/dashboard?folder={target_folder or current_folder}", status_code=302)

@router.get("/api/upload/get_url")
async def api_get_upload_url(request: Request, filename: str, folder: str = ""):
    if "username" not in request.session:
        return JSONResponse({"error": "Unauthorized"}, status_code=401)

    username = request.session["username"]
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_presigned_upload_url
    else:
        from app.services.storage import get_presigned_upload_url
    url = await run_sync(get_presigned_upload_url, username, filename, folder)
    if not url:
        return JSONResponse({"error": "Failed to generate upload URL"}, status_code=500)
    return {"url": url, "method": "PUT"}

@router.get("/api/upload/init")
async def api_upload_init(request: Request, filename: str, size: int, folder: str = ""):
    if "username" not in request.session:
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    if size <= 0:
        return JSONResponse({"error": "Empty files are not supported"}, status_code=400)
    if not getattr(config, 'LOCAL_MODE', False) and not (config.s3_client and config.B2_BUCKET_NAME):
        return JSONResponse({"error": "Cloud storage not configured"}, status_code=500)

    username = request.session["username"]

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import (
            PLAIN_CHUNK_SIZE_DEFAULT,
            chunk_b2_key,
            chunked_layout_prefix,
            manifest_b2_key,
        )
    else:
        from app.services.chunked_storage import (
            PLAIN_CHUNK_SIZE_DEFAULT,
            chunk_b2_key,
            chunked_layout_prefix,
            manifest_b2_key,
        )
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_file_extension, get_file_hash
    else:
        from app.services.file_ops import get_file_extension, get_file_hash
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_presigned_put_url_for_key
    else:
        from app.services.storage import get_presigned_put_url_for_key

    stored_name = get_file_hash(username, filename) + get_file_extension(filename)
    folder = (folder or "").strip("/")
    chunk_count = (size + PLAIN_CHUNK_SIZE_DEFAULT - 1) // PLAIN_CHUNK_SIZE_DEFAULT
    chunk_urls = []

    for idx in range(chunk_count):
        key = chunk_b2_key(username, folder, stored_name, idx)
        url = await run_sync(get_presigned_put_url_for_key, key, config.PRESIGNED_URL_EXPIRES_SECONDS)
        if not url:
            return JSONResponse({"error": "Failed to generate chunk upload URL"}, status_code=500)
        chunk_urls.append({"index": idx, "key": key, "url": url})

    man_key = manifest_b2_key(username, folder, stored_name)
    man_url = await run_sync(get_presigned_put_url_for_key, man_key, config.PRESIGNED_URL_EXPIRES_SECONDS)
    if not man_url:
        return JSONResponse({"error": "Failed to generate manifest upload URL"}, status_code=500)

    return {
        "stored_name": stored_name,
        "storage_prefix": chunked_layout_prefix(username, folder, stored_name) + "/",
        "manifest_key": man_key,
        "manifest_url": man_url,
        "chunk_size": PLAIN_CHUNK_SIZE_DEFAULT,
        "chunk_count": chunk_count,
        "chunk_urls": chunk_urls,
        "expires_in": config.PRESIGNED_URL_EXPIRES_SECONDS,
    }

@router.post("/api/upload/complete")
async def api_upload_complete(
    request: Request,
    filename: str = Form(...),
    size: int = Form(...),
    folder: str = Form(""),
    stored_name: str = Form(...),
    storage_prefix: str = Form(...),
    manifest_key: str = Form(...),
    chunk_count: int = Form(...),
    file_key_hex: str = Form(...),
    preview_kind: str = Form(""),
    preview: UploadFile | None = File(None),
):
    if "username" not in request.session:
        return JSONResponse({"error": "Unauthorized"}, status_code=401)

    username = request.session["username"]
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import PLAIN_CHUNK_SIZE_DEFAULT, chunked_layout_prefix, manifest_b2_key
    else:
        from app.services.chunked_storage import PLAIN_CHUNK_SIZE_DEFAULT, chunked_layout_prefix, manifest_b2_key
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_file_extension, get_file_hash
    else:
        from app.services.file_ops import get_file_extension, get_file_hash
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import save_e2ee_file_record
    else:
        from app.services.misc import save_e2ee_file_record

    folder = (folder or "").strip("/")
    expected_stored_name = get_file_hash(username, filename) + get_file_extension(filename)
    expected_prefix = chunked_layout_prefix(username, folder, expected_stored_name) + "/"
    expected_manifest_key = manifest_b2_key(username, folder, expected_stored_name)

    if stored_name != expected_stored_name:
        return JSONResponse({"error": "Stored filename mismatch"}, status_code=400)
    if storage_prefix != expected_prefix or manifest_key != expected_manifest_key:
        return JSONResponse({"error": "Storage metadata mismatch"}, status_code=400)
    expected_chunk_count = (size + PLAIN_CHUNK_SIZE_DEFAULT - 1) // PLAIN_CHUNK_SIZE_DEFAULT
    if chunk_count <= 0 or size <= 0 or chunk_count != expected_chunk_count:
        return JSONResponse({"error": "Invalid upload metadata"}, status_code=400)

    try:
        file_key = bytes.fromhex(file_key_hex)
    except ValueError:
        return JSONResponse({"error": "Invalid file key"}, status_code=400)
    if len(file_key) != 32:
        return JSONResponse({"error": "Invalid file key length"}, status_code=400)

    try:
        if not getattr(config, 'LOCAL_MODE', False):
            await run_sync(config.s3_client.head_object, Bucket=config.B2_BUCKET_NAME, Key=manifest_key)
    except Exception:
        return JSONResponse({"error": "Uploaded manifest was not found"}, status_code=400)

    prev_ext = None
    if preview and preview.filename and preview_kind in ("image", "video"):
        pbytes = await preview.read()
        if pbytes:
            prev_ext = await run_sync(save_preview_bytes, stored_name, pbytes, preview_kind)

    await run_sync(
        save_e2ee_file_record,
        username=username,
        stored_name=stored_name,
        original_name=filename,
        folder=folder,
        storage_prefix=storage_prefix,
        manifest_key=manifest_key,
        preview_key=None,
        chunk_count=chunk_count,
        file_key=file_key,
        preview_ext=prev_ext,
        size_bytes_override=size
    )
    return {"status": "success", "stored_name": stored_name}
