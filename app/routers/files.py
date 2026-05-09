"""
app/routers/files.py

File serving routes: view, download, delete, move, cache previews, viewer page.
Heavy I/O (decrypt, B2 download) runs in the thread-pool so the event loop
is never blocked during large file transfers.
"""
from __future__ import annotations

import hashlib
import os
import re
import time

import aiofiles
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse

import config
from app.core.dependencies import run_sync
from app.core.security import get_flashed_messages, require_login
from app.core.templates import templates

router = APIRouter()

_preview_miss_cache: dict[str, float] = {}  # filename -> timestamp of miss
_PREVIEW_MISS_TTL = 60  # seconds before retrying a missed preview

def _get_file_key_log(username, password, filename, folder, enc_bytes, source, op):
    from app.services.misc import get_file_key_with_decryption_log
    return get_file_key_with_decryption_log(username, password, filename, folder, enc_bytes, source, op)

def _decrypt(enc_bytes, key):
    from app.services.crypto import decrypt_bytes
    return decrypt_bytes(enc_bytes, key)

def _b2_download(b2_key):
    import config as _cfg
    if not _cfg.s3_client:
        return None
    try:
        resp = _cfg.s3_client.get_object(Bucket=_cfg.B2_BUCKET_NAME, Key=b2_key)
        return resp["Body"].read()
    except Exception as exc:
        print(f"B2 download failed {b2_key}: {exc}")
        return None

def _download_cache_b2(cache_file):
    from app.services.storage import download_cache_from_b2
    return download_cache_from_b2(cache_file)

def _get_mime(name):
    from app.services.file_ops import get_mime_type
    return get_mime_type(name)

def _delete_files(username, filenames, folder):
    from app.services.file_ops import delete_files_helper
    return delete_files_helper(username, filenames, folder)

def _move_files(username, filenames, src, tgt):
    from app.services.file_ops import move_files_helper
    return move_files_helper(username, filenames, src, tgt)

def _delete_folder_db(username, folder_prefix):
    from app.models.files import delete_files_in_folder
    return delete_files_in_folder(username, folder_prefix)

async def _load_enc_bytes(username: str, folder: str, filename: str):
    """
    Returns (enc_bytes, source) from local disk first, then B2.
    All I/O is async-safe (aiofiles for local, executor for B2).
    """
    enc_dir = os.path.join(config.USERS_DIR, username, "encrypted")
    if folder:
        enc_dir = os.path.join(enc_dir, folder)
    enc_path = os.path.join(enc_dir, filename + ".e")

    if os.path.exists(enc_path):
        async with aiofiles.open(enc_path, "rb") as fh:
            return await fh.read(), "local"

    if config.B2_KEY_ID:
        b2_key = f"{username}/encrypted/"
        if folder:
            b2_key += f"{folder}/"
        b2_key += f"{filename}.e"
        enc_bytes = await run_sync(_b2_download, b2_key)
        if enc_bytes:

            os.makedirs(enc_dir, exist_ok=True)
            async with aiofiles.open(enc_path, "wb") as fh:
                await fh.write(enc_bytes)
            return enc_bytes, "bucket"

    return None, None

@router.get("/view/{filetype}/{filename}")
async def view_file(request: Request, filetype: str, filename: str, folder: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    password = request.session.get("password", "")

    enc_bytes, source = await _load_enc_bytes(username, folder, filename)
    if enc_bytes is None:
        return Response("File not found", status_code=404)

    key, file_row, key_error = await run_sync(
        _get_file_key_log, username, password, filename, folder, enc_bytes, source, "view"
    )
    if key_error:
        return Response("Error decrypting file", status_code=500)

    decrypted = await run_sync(_decrypt, enc_bytes, key)
    original_name = file_row["original_name"] if file_row else filename
    mime = await run_sync(_get_mime, original_name)

    file_size = len(decrypted)
    range_header = request.headers.get("Range")

    if range_header:
        m = re.match(r"bytes=(\d*)-(\d*)", range_header)
        if m:
            start = int(m.group(1)) if m.group(1) else 0
            end = int(m.group(2)) if m.group(2) else file_size - 1
            if start >= file_size:
                return Response("Requested Range Not Satisfiable", status_code=416)
            end = min(end, file_size - 1)
            chunk = decrypted[start:end + 1]
            return Response(
                chunk,
                status_code=206,
                headers={
                    "Content-Type": mime,
                    "Content-Range": f"bytes {start}-{end}/{file_size}",
                    "Accept-Ranges": "bytes",
                    "Content-Length": str(len(chunk)),
                },
            )

    return Response(
        decrypted,
        headers={
            "Content-Type": mime,
            "Content-Length": str(file_size),
            "Accept-Ranges": "bytes",
        },
    )

@router.get("/download/{filetype}/{filename}")
async def download_file(request: Request, filetype: str, filename: str, folder: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    password = request.session.get("password", "")

    enc_bytes, source = await _load_enc_bytes(username, folder, filename)
    if enc_bytes is None:
        return Response("File not found", status_code=404)

    key, file_row, key_error = await run_sync(
        _get_file_key_log, username, password, filename, folder, enc_bytes, source, "download"
    )
    if key_error:
        return Response("Error decrypting file", status_code=500)

    decrypted = await run_sync(_decrypt, enc_bytes, key)
    original_name = file_row["original_name"] if file_row else filename

    return Response(
        decrypted,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f'attachment; filename="{original_name}"',
            "Content-Length": str(len(decrypted)),
        },
    )

@router.post("/delete/{filetype}/{filename}")
async def delete_file(request: Request, filetype: str, filename: str):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    await run_sync(_delete_files, request.session["username"], [filename], current_folder)
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.post("/delete_multiple")
async def delete_multiple(request: Request):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    selected = form.getlist("selected_files")
    if selected:
        count = await run_sync(_delete_files, request.session["username"], selected, current_folder)
        print(f"Deleted {count} files")
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.post("/move_file/{filename}")
async def move_file(request: Request, filename: str):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    target_folder = form.get("target_folder", "")
    await run_sync(_move_files, request.session["username"], [filename], current_folder, target_folder)
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.post("/move_files_batch")
async def move_files_batch(request: Request):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    target_folder = form.get("target_folder", "")
    files = form.getlist("files[]")
    if files:
        await run_sync(_move_files, request.session["username"], files, current_folder, target_folder)
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.post("/delete_folder/{foldername}")
async def delete_folder(request: Request, foldername: str):
    redir = require_login(request)
    if redir:
        return redir

    import shutil
    from app.services.file_ops import get_user_path  

    username = request.session["username"]
    form = await request.form()
    current_folder = form.get("current_folder", "")

    for filetype in ("decrypted", "encrypted"):
        inner = os.path.join(current_folder, foldername) if current_folder else foldername
        folder_path = os.path.join(config.USERS_DIR, username, filetype, inner)
        if os.path.exists(folder_path):
            await run_sync(shutil.rmtree, folder_path)

    folder_prefix = (
        (os.path.join(current_folder, foldername).replace("\\", "/") if current_folder else foldername)
    ).rstrip("/")
    await run_sync(_delete_folder_db, username, folder_prefix)
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

@router.get("/cache/{filename}")
async def serve_cached_preview(request: Request, filename: str, ext: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    # Skip known misses that are still within the TTL window
    miss_ts = _preview_miss_cache.get(filename)
    if miss_ts and not ext and (time.time() - miss_ts < _PREVIEW_MISS_TTL):
        return Response("Cache not found", status_code=404)

    from app.services.crypto import decrypt_bytes, derive_key
    key = derive_key("cache", "vault")

    target = None
    mime = None

    if ext:
        possible = [(filename + ext, "video/mp4" if "mp4" in ext else "image/jpeg")]
    else:
        possible = [
            (filename + "_thumb.jpg.e", "image/jpeg"),
            (filename + "_strip.jpg.e", "image/jpeg"),
            (filename + "_grid.jpg.e", "image/jpeg"),
            (filename + "_preview.mp4.e", "video/mp4"),
        ]

    for cache_file, preview_mime in possible:
        local_path = os.path.join(config.CACHE_DIR, cache_file)
        if os.path.exists(local_path):
            target = local_path
            mime = preview_mime
            break
        elif config.B2_KEY_ID:
            found = await run_sync(_download_cache_b2, cache_file)
            if found:
                target = local_path
                mime = preview_mime
                break

    if not target:
        _preview_miss_cache[filename] = time.time()
        return Response("Cache not found", status_code=404)

    stat = os.stat(target)
    etag = hashlib.md5(f"{target}:{stat.st_mtime}:{stat.st_size}".encode()).hexdigest()
    if request.headers.get("If-None-Match") == etag:
        return Response(status_code=304)

    async with aiofiles.open(target, "rb") as fh:
        enc_bytes = await fh.read()

    decrypted = await run_sync(decrypt_bytes, enc_bytes, key)
    file_size = len(decrypted)
    range_header = request.headers.get("Range")

    cache_headers = {
        "Content-Type": mime,
        "Cache-Control": "private, max-age=86400",
        "ETag": etag,
        "Accept-Ranges": "bytes",
    }

    if range_header:
        m = re.match(r"bytes=(\d*)-(\d*)", range_header)
        if m:
            start = int(m.group(1)) if m.group(1) else 0
            end = int(m.group(2)) if m.group(2) else file_size - 1
            if start >= file_size:
                return Response("Requested Range Not Satisfiable", status_code=416)
            end = min(end, file_size - 1)
            chunk = decrypted[start:end + 1]
            return Response(
                chunk,
                status_code=206,
                headers={**cache_headers, "Content-Range": f"bytes {start}-{end}/{file_size}", "Content-Length": str(len(chunk))},
            )

    return Response(decrypted, headers={**cache_headers, "Content-Length": str(file_size)})

@router.get("/api/file_auth/{filename}")
async def api_file_auth(request: Request, filename: str, folder: str = ""):
    if "username" not in request.session:
        return Response('{"error":"Unauthorized"}', status_code=401, media_type="application/json")

    username = request.session["username"]
    password = request.session.get("password", "")

    key, file_row, key_error = await run_sync(
        _get_file_key_log, username, password, filename, folder, None, "bucket", "auth"
    )
    if key_error or not file_row:
        return Response('{"error":"Error getting file key"}', status_code=500, media_type="application/json")

    file_row = dict(file_row)
    if not file_row.get("b2_key") or not config.B2_KEY_ID:
        return Response('{"error":"File not in cloud storage"}', status_code=404, media_type="application/json")

    import json
    presigned_url = await run_sync(_gen_presigned, file_row["b2_key"])
    if not presigned_url:
        return Response('{"error":"B2 presigned URL failed"}', status_code=500, media_type="application/json")

    mime = await run_sync(_get_mime, file_row["original_name"])
    payload = json.dumps({"url": presigned_url, "key": key.hex(), "mime": mime, "original_name": file_row["original_name"]})
    return Response(payload, media_type="application/json", headers={"Access-Control-Allow-Origin": "*"})

def _gen_presigned(b2_key: str):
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

@router.get("/client_viewer/{filename}", response_class=HTMLResponse)
async def client_viewer(request: Request, filename: str, folder: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    return templates.TemplateResponse(
        "viewer.html",
        {
            "request": request,
            "filename": filename,
            "folder": folder,
            "share_token": None,
            "share_secret": None,
            "session_username": request.session["username"],
        },
    )
