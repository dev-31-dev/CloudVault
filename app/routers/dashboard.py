"""
app/routers/dashboard.py

Dashboard and cloud-file management routes.
Every Supabase / B2 / disk call is offloaded to the thread-pool executor
via run_sync() so the event loop stays non-blocking.
"""
from __future__ import annotations

import os
import re
import secrets
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from Crypto.Random import get_random_bytes

import config
from app.core.dependencies import run_sync
from app.core.security import flash, get_flashed_messages, require_login
from app.core.templates import templates
from app.services.previews import save_preview_bytes

import glob
import json
import threading

router = APIRouter()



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

def _list_files(username, folder):
    from app.models.files import list_files
    return list_files(username, folder)

def _list_share_links(username):
    from app.models.shares import list_share_links
    return list_share_links(username)

def _get_storage_usage(username):
    from app.services.storage import get_user_storage_usage
    return get_user_storage_usage(username)

def _get_egress(username):
    from app.services.storage import get_egress_usage
    return get_egress_usage(username)

def _get_sync_status(username):
    from app.services.storage import get_user_sync_status
    return get_user_sync_status(username)

def _sort_files(files_info, sort_by):
    from app.services.file_ops import sort_files
    return sort_files(files_info, sort_by)

def _format_size(size):
    from app.services.file_ops import format_file_size
    return format_file_size(size)

def _get_upload_delta(username, files, folder):
    from app.services.storage import get_upload_storage_delta
    return get_upload_storage_delta(username, files, folder)

def _encrypt_file(dec_path, file_key, enc_path):
    from app.services.crypto import encrypt_file
    encrypt_file(dec_path, file_key, enc_path)

def _get_mime(name):
    from app.services.file_ops import get_mime_type
    return get_mime_type(name)

def _save_e2ee_record(username, stored_name, original_name, folder,
                      enc_path, b2_key, file_key, preview_ext=None):
    from app.services.misc import save_e2ee_file_record
    return save_e2ee_file_record(
        username, stored_name, original_name, folder,
        enc_path, b2_key, file_key, preview_ext=preview_ext,
    )

def _upload_to_b2(local_path, b2_key):
    """Blocking B2 upload via legacy sync boto3 client with retries."""
    import config as _cfg
    import time
    
    max_retries = 3
    retry_delay = 2
    last_exc = None
    
    for attempt in range(1, max_retries + 1):
        try:
            _cfg.s3_client.upload_file(local_path, _cfg.B2_BUCKET_NAME, b2_key)
            return
        except Exception as exc:
            last_exc = exc
            print(f"B2 upload attempt {attempt}/{max_retries} failed for {b2_key}: {exc}")
            if attempt < max_retries:
                time.sleep(retry_delay)
                retry_delay *= 2
                
    raise RuntimeError(f"B2 upload failed after {max_retries} attempts: {last_exc}")

def _delete_from_supabase(username, filename, folder, new_name):
    import config as _cfg
    if _cfg.supabase is not None:
        _cfg.supabase.table("files").update({"original_name": new_name}).match({
            "owner_username": username,
            "folder": folder or "",
            "stored_name": filename,
        }).execute()

def _delete_files(username, filenames, folder):
    from app.services.file_ops import delete_files_helper
    return delete_files_helper(username, filenames, folder)

def _move_files(username, filenames, src_folder, tgt_folder):
    from app.services.file_ops import move_files_helper
    return move_files_helper(username, filenames, src_folder, tgt_folder)

def _push_single_file(username, rel_key):
    from app.services.sync import push_single_file_to_b2
    return push_single_file_to_b2(username, rel_key)

def _update_b2_key(username, filename, folder, b2_key):
    import config as _cfg
    if _cfg.supabase is not None:
        _cfg.supabase.table("files").update({"b2_key": b2_key}).match({
            "owner_username": username,
            "folder": folder or "",
            "stored_name": filename,
        }).execute()

def _get_file_key_for_user(username, password, filename, folder):
    from app.services.misc import get_file_key_for_current_user
    return get_file_key_for_current_user(username, password, filename, folder)

def _encrypt_key_for_share(file_key, token, secret):
    from app.services.crypto import encrypt_file_key_for_share
    return encrypt_file_key_for_share(file_key, token, secret)

def _create_share(username, filename, folder, token, secret, enc_key):
    from app.models.shares import create_share_link
    return create_share_link(username, filename, folder, token, secret, enc_key)

def _get_file(username, filename, folder):
    from app.models.files import get_file
    return get_file(username, filename, folder)

def _get_share_links_for_file(username):
    from app.models.shares import list_share_links
    return list_share_links(username)

def _supabase_query_folders(username):
    import config as _cfg
    if _cfg.supabase is None:
        return []
    res = _cfg.supabase.table("files").select("folder").eq("owner_username", username).execute()
    return res.data

# Detached daemon upload logic was removed because it is fundamentally unsafe
# in FastAPI/Uvicorn environments where the worker lifecycle isn't bound to background threads.
# Uploads must remain request-bound to ensure they are tracked and completed safely.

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
            "source": "cloud" if f.get("b2_key") else "local",
            "preview_ext": f.get("preview_ext"),
        })

    folders: set[str] = set()
    base_enc = os.path.join(config.USERS_DIR, username, "encrypted")
    if os.path.exists(enc_dir):
        for item in os.listdir(enc_dir):
            if os.path.isdir(os.path.join(enc_dir, item)):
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
    cloud_library = {"folders": [], "images": [], "videos": [], "audio": [], "documents": [], "trash": []}
    folder_names: dict[str, str] = {}
    cc_clean = (current_folder or "").strip("/")
    cp2 = f"{cc_clean}/" if cc_clean else ""

    # Build cloud_library from Supabase files_info (available immediately
    # after upload) instead of B2 sync status (only available after the
    # background upload thread finishes).
    for f in files_info:
        ext = f["type"]  # already lowercased with leading dot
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

    file_parts: list[tuple[UploadFile, bytes]] = []
    for u in real_files:
        file_parts.append((u, await u.read()))

    storage_usage = await run_sync(_get_storage_usage, username)

    upload_delta = sum(len(b) for _, b in file_parts)
    if storage_usage["used_bytes"] + upload_delta > storage_usage["limit_bytes"]:
        flash(
            request,
            f"Upload blocked: this would exceed your {storage_usage['limit']} storage limit. "
            f"You have {storage_usage['remaining']} remaining.",
        )
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    from app.services.file_ops import get_file_hash, get_file_extension

    pending_b2: list[tuple[str, str, int]] = []
    total_b2_bytes = 0

    for index, (upload, raw) in enumerate(file_parts):
        file_hash = get_file_hash(username, upload.filename)
        file_ext = get_file_extension(upload.filename)
        hashed_name = file_hash + file_ext

        dec_path = os.path.join(dec_dir, hashed_name)
        enc_path = os.path.join(enc_dir, hashed_name + ".e")
        enc_tmp = enc_path + ".uploading"

        import aiofiles
        async with aiofiles.open(dec_path, "wb") as fh:
            await fh.write(raw)

        file_key = get_random_bytes(32)
        await run_sync(_encrypt_file, dec_path, file_key, enc_tmp)
        os.remove(dec_path)

        b2_key = None
        upload_success = False

        if config.s3_client and config.B2_BUCKET_NAME:
            b2_key = f"{username}/encrypted"
            if current_folder:
                b2_key += f"/{current_folder}"
            b2_key += f"/{hashed_name}.e"

            import time
            import threading
            import traceback

            start_time = time.time()
            pid = os.getpid()
            thread_name = threading.current_thread().name
            print(f"[UPLOAD START] PID={pid}, Thread={thread_name}, file={enc_tmp}, b2_key={b2_key}")

            try:
                # Synchronous request-bound upload in the FastAPI threadpool.
                # This guarantees that Uvicorn won't recycle the worker while uploading.
                await run_sync(_upload_to_b2, enc_tmp, b2_key)
                duration = time.time() - start_time
                print(f"[UPLOAD SUCCESS] PID={pid}, Thread={thread_name}, file={enc_tmp}, duration={duration:.2f}s")
                upload_success = True
                
                # Cleanup local encrypted file immediately after successful upload
                if os.path.exists(enc_tmp):
                    os.remove(enc_tmp)
            except Exception as exc:
                duration = time.time() - start_time
                print(f"[UPLOAD FAILED] PID={pid}, Thread={thread_name}, file={enc_tmp}, duration={duration:.2f}s")
                traceback.print_exc()
                
                # Cleanup local encrypted file to avoid orphans
                if os.path.exists(enc_tmp):
                    os.remove(enc_tmp)
                
                # Fast fail the entire request if any file upload fails
                from fastapi.responses import JSONResponse
                return JSONResponse(
                    {"status": "error", "message": f"Cloud upload failed: {str(exc)}"}, 
                    status_code=500
                )
        else:
            # Local-only fallback
            os.replace(enc_tmp, enc_path)
            upload_success = True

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

        # 4. Save DB metadata ONLY after successful upload.
        # This prevents orphaned DB rows that point to non-existent B2 files.
        if upload_success:
            await run_sync(
                _save_e2ee_record,
                username, hashed_name, upload.filename, current_folder,
                enc_path if not b2_key else None,  # DB doesn't need local path if B2 is used
                b2_key, file_key, prev_ext,
            )

    accept = request.headers.get("accept", "")
    x_req = request.headers.get("x-requested-with", "")
    if "application/json" in accept or x_req.lower() == "xmlhttprequest":
        from fastapi.responses import JSONResponse
        return JSONResponse({"status": "done", "upload_id": upload_id})

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.post("/cloud/file/delete")
async def cloud_file_delete(
    request: Request,
    current_folder: str = Form(""),
    filename: list[str] = Form(default=[]),
    selected_files: list[str] = Form(default=[]),
    selected_folders: list[str] = Form(default=[]),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    filenames = filename or selected_files
    if filenames:
        for i, fn in enumerate(filenames):
            ff = selected_folders[i] if i < len(selected_folders) else current_folder
            await run_sync(_delete_files, username, [fn], ff)
        flash(request, f"Deleted {len(filenames)} file(s).")

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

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
        await run_sync(_delete_from_supabase, username, filename, current_folder, new_name.strip())
        flash(request, "File renamed.")

    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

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

@router.post("/cloud/file/share_with_upload")
async def cloud_file_share_with_upload(
    request: Request,
    current_folder: str = Form(""),
    filename: str = Form(""),
):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    rel_key = f"{current_folder}/{filename}.e" if current_folder else f"{filename}.e"
    success, msg = await run_sync(_push_single_file, username, rel_key)
    if not success:
        flash(request, f"Upload to cloud failed: {msg}")
        return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

    b2_key = f"{username}/encrypted/{rel_key}"
    await run_sync(_update_b2_key, username, filename, current_folder, b2_key)

    from starlette.datastructures import FormData
    request._form = FormData([("current_folder", current_folder), ("filename", filename)])  
    return await cloud_file_add_to_shared(request, current_folder=current_folder, filename=filename)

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
