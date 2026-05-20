"""
Routes for viewing, downloading, and managing files.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from urllib.parse import quote

import aiofiles
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse

import config
from app.core.dependencies import run_sync
from app.core.security import get_flashed_messages, require_login
from app.core.templates import templates

router = APIRouter()

# Global cache for missed preview requests to avoid redundant checks
_preview_miss_cache: dict[str, float] = {}
_PREVIEW_MISS_TTL = 60

# Retrieve and decrypt a file key with detailed logging
def _get_file_key_log(username, password, filename, folder, enc_bytes, source, op):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import get_file_key_with_decryption_log
    else:
        from app.services.misc import get_file_key_with_decryption_log
    return get_file_key_with_decryption_log(username, password, filename, folder, enc_bytes, source, op)

# Download a cached preview file from B2 storage
def _download_cache_b2(cache_file):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import download_cache_from_b2
    else:
        from app.services.storage import download_cache_from_b2
    return download_cache_from_b2(cache_file)

# Determine the MIME type of a file
def _get_mime(name):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import get_mime_type
    else:
        from app.services.file_ops import get_mime_type
    return get_mime_type(name)

# Helper to delete multiple files for a user
def _delete_files(username, filenames, folder):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import delete_files_helper
    else:
        from app.services.file_ops import delete_files_helper
    return delete_files_helper(username, filenames, folder)

# Helper to move multiple files for a user
def _move_files(username, filenames, src, tgt):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.file_ops import move_files_helper
    else:
        from app.services.file_ops import move_files_helper
    return move_files_helper(username, filenames, src, tgt)

# Delete all file records within a specific folder from the database
def _delete_folder_db(username, folder_prefix):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import delete_files_in_folder
    else:
        from app.models.files import delete_files_in_folder
    return delete_files_in_folder(username, folder_prefix)

# Fetch and decrypt the manifest for a chunked file
def _sync_load_chunked_manifest(username: str, folder: str, stored_name: str, manifest_key: str, key: bytes):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import decrypt_manifest, fetch_encrypted_manifest
    else:
        from app.services.chunked_storage import decrypt_manifest, fetch_encrypted_manifest
    enc_m = fetch_encrypted_manifest(username, folder, stored_name, manifest_key)
    return decrypt_manifest(enc_m, key)

# Build browser-direct playback metadata with presigned B2 chunk URLs
def _build_direct_playback_payload(username: str, folder: str, stored_name: str, manifest: dict):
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
        key = chunk_b2_key(username, folder or "", stored_name, idx)
        url = get_presigned_get_url_for_key(key, config.PRESIGNED_URL_EXPIRES_SECONDS)
        if not url:
            raise RuntimeError("direct_chunk_url_failed")
        chunks.append({"index": idx, "url": url})
    return chunks

# Stream a file for inline viewing
@router.get("/view/{filetype}/{filename}")
async def view_file(request: Request, filetype: str, filename: str, folder: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    password = request.session.get("password", "")

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import get_file
    else:
        from app.models.files import get_file
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import prepare_chunked_byte_stream
    else:
        from app.services.chunked_storage import prepare_chunked_byte_stream

    file_row_meta = await run_sync(get_file, username, filename, folder)
    if file_row_meta is None:
        return Response("File not found", status_code=404)

    if not file_row_meta.get("manifest_key"):
        return Response("File missing storage metadata", status_code=404)

    key, file_row, key_error = await run_sync(
        _get_file_key_log, username, password, filename, folder, None, "bucket", "view"
    )
    if key_error:
        return Response("Error decrypting file", status_code=500)

    original_name = file_row["original_name"] if file_row else filename
    mime = await run_sync(_get_mime, original_name)
    try:
        manifest = await run_sync(
            _sync_load_chunked_manifest,
            username,
            folder,
            filename,
            file_row_meta["manifest_key"],
            key,
        )
    except Exception:
        return Response("Error loading encrypted manifest", status_code=500)

    try:
        status, hdrs, body_it = prepare_chunked_byte_stream(
            username=username,
            folder=folder or "",
            stored_name=filename,
            manifest=manifest,
            file_key=key,
            range_header=request.headers.get("Range"),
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

    return StreamingResponse(body_it, status_code=status, headers=hdrs)

# Download a file directly
@router.get("/download/{filetype}/{filename}")
async def download_file(request: Request, filetype: str, filename: str, folder: str = ""):
    redir = require_login(request)
    if redir:
        return redir

    username = request.session["username"]
    password = request.session.get("password", "")

    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.files import get_file
    else:
        from app.models.files import get_file
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.chunked_storage import prepare_chunked_byte_stream
    else:
        from app.services.chunked_storage import prepare_chunked_byte_stream

    file_row_meta = await run_sync(get_file, username, filename, folder)
    if file_row_meta is None:
        return Response("File not found", status_code=404)

    if not file_row_meta.get("manifest_key"):
        return Response("File missing storage metadata", status_code=404)

    key, file_row, key_error = await run_sync(
        _get_file_key_log, username, password, filename, folder, None, "bucket", "download"
    )
    if key_error:
        return Response("Error decrypting file", status_code=500)

    original_name = file_row["original_name"] if file_row else filename
    try:
        manifest = await run_sync(
            _sync_load_chunked_manifest,
            username,
            folder,
            filename,
            file_row_meta["manifest_key"],
            key,
        )
    except Exception:
        return Response("Error loading encrypted manifest", status_code=500)

    try:
        status, hdrs, body_it = prepare_chunked_byte_stream(
            username=username,
            folder=folder or "",
            stored_name=filename,
            manifest=manifest,
            file_key=key,
            range_header=request.headers.get("Range"),
            media_type="application/octet-stream",
            attachment_filename=original_name,
        )
    except ValueError as ve:
        if ve.args and ve.args[0] == "range_not_satisfiable":
            return Response(
                "Requested Range Not Satisfiable",
                status_code=416,
                headers={"Content-Range": f"bytes */{int(manifest['plaintext_size'])}"},
            )
        return Response("Bad range", status_code=400)

    return StreamingResponse(body_it, status_code=status, headers=hdrs)

# Delete a single file
@router.post("/delete/{filetype}/{filename}")
async def delete_file(request: Request, filetype: str, filename: str):
    redir = require_login(request)
    if redir:
        return redir

    form = await request.form()
    current_folder = form.get("current_folder", "")
    await run_sync(_delete_files, request.session["username"], [filename], current_folder)
    return RedirectResponse(url=f"/dashboard?folder={current_folder}", status_code=302)

# Delete multiple selected files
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

# Move a single file to a target folder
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

# Move multiple files to a target folder in one request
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

# Delete an entire folder and its contents
@router.post("/delete_folder/{foldername}")
async def delete_folder(request: Request, foldername: str):
    redir = require_login(request)
    if redir:
        return redir

    import shutil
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

# Bounded LRU cache for decrypted preview content to avoid re-decrypting on every request
import functools

@functools.lru_cache(maxsize=32)
def _decrypt_preview_cached(file_path: str, mtime: float):
    """Decrypt a preview file and cache the result. The mtime parameter
    ensures the cache is invalidated when the file changes on disk."""
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import decrypt_bytes, derive_key
    else:
        from app.services.crypto import decrypt_bytes, derive_key
    key = derive_key("cache", "vault")
    with open(file_path, "rb") as fh:
        enc_bytes = fh.read()
    decrypted = decrypt_bytes(enc_bytes, key)
    del enc_bytes
    return bytes(decrypted)

# Serve a cached and decrypted preview image or video strip
@router.get("/cache/{filename}")
async def serve_cached_preview(request: Request, filename: str, ext: str = ""):
    redir = require_login(request)
    if redir:
        return redir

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

# Provide authentication and metadata for client-side file viewing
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
    if not file_row.get("manifest_key") or not (getattr(config, 'LOCAL_MODE', False) or config.B2_KEY_ID):
        return Response('{"error":"File not in cloud storage"}', status_code=404, media_type="application/json")

    mime = await run_sync(_get_mime, file_row["original_name"])

    stream_url = str(request.url_for("view_file", filetype="file", filename=filename))
    stream_url += f"?folder={quote(folder or '')}"
    payload = json.dumps(
        {
            "chunked": True,
            "stream_url": stream_url,
            "key": key.hex(),
            "mime": mime,
            "original_name": file_row["original_name"],
        }
    )
    return Response(payload, media_type="application/json", headers={"Access-Control-Allow-Origin": "*"})

# Display the specialized client-side file viewer page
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
