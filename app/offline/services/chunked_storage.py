"""
Logic for handling end-to-end encrypted chunked file storage on B2 or local disk.
"""
from __future__ import annotations

import io
import json
import logging
import os
import re
import threading
import time
import traceback
from typing import Any, Iterator, Optional

import config
from app.offline.services.crypto import decrypt_bytes, encrypt_bytes_for_storage

logger = logging.getLogger(__name__)

CHUNKED_ENCRYPTION_VERSION = 3
MANIFEST_SCHEMA_V1 = 1
B2_UPLOAD_MAX_RETRIES = 3
PLAIN_CHUNK_SIZE_DEFAULT = config.UPLOAD_CHUNK_SIZE_BYTES

# Get the storage prefix for a chunked file layout
def chunked_layout_prefix(username: str, folder: str, stored_name: str) -> str:
    folder = (folder or "").strip("/").replace("\\", "/")
    base = f"{username}/encrypted"
    if folder:
        base = f"{base}/{folder}"
    return f"{base}/{stored_name}"

# Get the B2 key for a file's manifest
def manifest_b2_key(username: str, folder: str, stored_name: str) -> str:
    return f"{chunked_layout_prefix(username, folder, stored_name)}/manifest.e"

# Get the B2 key for a specific chunk index
def chunk_b2_key(username: str, folder: str, stored_name: str, chunk_index: int) -> str:
    return f"{chunked_layout_prefix(username, folder, stored_name)}/chunks/{chunk_index:06d}.e"

# Get the local file path for a manifest
def local_manifest_path(username: str, folder: str, stored_name: str) -> str:
    enc_dir = os.path.join(config.USERS_DIR, username, "encrypted")
    if folder:
        enc_dir = os.path.join(enc_dir, folder)
    base = os.path.join(enc_dir, stored_name)
    return os.path.join(base, "manifest.e")

# Get the local file path for a specific chunk index
def local_chunk_path(username: str, folder: str, stored_name: str, chunk_index: int) -> str:
    enc_dir = os.path.join(config.USERS_DIR, username, "encrypted")
    if folder:
        enc_dir = os.path.join(enc_dir, folder)
    base = os.path.join(enc_dir, stored_name)
    return os.path.join(base, "chunks", f"{chunk_index:06d}.e")

# Build a version 1 manifest dictionary
def build_manifest_v1(
    plaintext_size: int,
    plain_chunk_size: int,
    chunk_count: int,
) -> dict[str, Any]:
    return {
        "v": MANIFEST_SCHEMA_V1,
        "scheme": "chunked_aes_gcm_v1",
        "plaintext_size": plaintext_size,
        "plain_chunk_size": plain_chunk_size,
        "chunk_count": chunk_count,
    }

# Verify that the manifest's plaintext size aligns with its chunk count
def manifest_plaintext_matches_chunks(manifest: dict[str, Any]) -> bool:
    pt = int(manifest["plaintext_size"])
    pcs = int(manifest["plain_chunk_size"])
    n = int(manifest["chunk_count"])
    if pt <= 0 or pcs <= 0 or n <= 0:
        return False
    expected = (pt + pcs - 1) // pcs
    return expected == n

# Decrypt and validate a JSON manifest
def decrypt_manifest(enc_manifest: bytes, file_key: bytes) -> dict[str, Any]:
    raw = decrypt_bytes(enc_manifest, file_key)
    manifest = json.loads(raw.decode("utf-8"))
    if manifest.get("v") != MANIFEST_SCHEMA_V1:
        raise ValueError("unsupported_manifest_version")
    if manifest.get("scheme") != "chunked_aes_gcm_v1":
        raise ValueError("unsupported_manifest_scheme")
    if not manifest_plaintext_matches_chunks(manifest):
        raise ValueError("manifest_inconsistent")
    return manifest

# Internal helper to log the current process and thread IDs
def _worker_pid_thread() -> dict[str, Any]:
    return {
        "pid": os.getpid(),
        "thread": threading.current_thread().name,
    }

# Upload a byte blob to local storage instead of B2
def upload_bytes_to_b2_with_retries(body: bytes, b2_key: str, log_extra: dict[str, Any]) -> None:
    parts = b2_key.split("/", 1)
    if len(parts) == 2:
        local_path = os.path.join(config.USERS_DIR, parts[0], parts[1])
    else:
        local_path = os.path.join(config.USERS_DIR, b2_key)
    os.makedirs(os.path.dirname(local_path), exist_ok=True)
    with open(local_path, "wb") as f:
        f.write(body)

# Delete all local objects that share a specific key prefix
def delete_b2_objects_with_prefix(prefix: str) -> None:
    parts = prefix.strip("/").split("/", 1)
    if len(parts) == 2:
        local_path = os.path.join(config.USERS_DIR, parts[0], parts[1])
    else:
        local_path = os.path.join(config.USERS_DIR, prefix)
    import shutil
    if os.path.isdir(local_path):
        shutil.rmtree(local_path, ignore_errors=True)
    elif os.path.isfile(local_path):
        try:
            os.remove(local_path)
        except OSError:
            pass

# Retrieve the encrypted manifest from local disk
def fetch_encrypted_manifest(
    username: str,
    folder: str,
    stored_name: str,
    b2_manifest_key: str,
) -> bytes:
    local_path = local_manifest_path(username, folder, stored_name)
    if os.path.isfile(local_path):
        with open(local_path, "rb") as fh:
            return fh.read()
    raise FileNotFoundError("manifest_missing")

# Retrieve an encrypted chunk from local disk
def fetch_encrypted_chunk(
    username: str,
    folder: str,
    stored_name: str,
    chunk_index: int,
    b2_chunk_key: str,
) -> bytes:
    local_path = local_chunk_path(username, folder, stored_name, chunk_index)
    if os.path.isfile(local_path):
        with open(local_path, "rb") as fh:
            return fh.read()
    raise FileNotFoundError("chunk_missing")

# Generate a plaintext stream by decrypting chunks sequentially
def iter_plaintext_chunks_streaming(
    username: str,
    folder: str,
    stored_name: str,
    manifest: dict[str, Any],
    file_key: bytes,
    byte_start: int,
    byte_end: int,
) -> Iterator[bytes]:
    pt_size = int(manifest["plaintext_size"])
    pcs = int(manifest["plain_chunk_size"])
    n_chunks = int(manifest["chunk_count"])

    if byte_start >= pt_size or byte_start > byte_end:
        return
    end = min(byte_end, pt_size - 1)
    first = byte_start // pcs
    last = end // pcs

    for ci in range(first, last + 1):
        if ci < 0 or ci >= n_chunks:
            continue
        b2_ck = chunk_b2_key(username, folder, stored_name, ci)

        t0 = time.time()
        enc_ck = fetch_encrypted_chunk(username, folder, stored_name, ci, b2_ck)
        plain_ck = decrypt_bytes(enc_ck, file_key)
        del enc_ck  # Free encrypted buffer immediately
        ck_start = ci * pcs
        ck_end = min(ck_start + pcs, pt_size) - 1
        seg_a = max(byte_start, ck_start) - ck_start
        seg_b = min(end, ck_end) - ck_start

        chunk_data = plain_ck[seg_a : seg_b + 1]
        del plain_ck  # Free decrypted buffer immediately
        t1 = time.time()

        logger.info(
            "chunk_stream_yield username=%s file=%s chunk_index=%s fetch_time_ms=%.1f yield_len=%s",
            username, stored_name, ci, (t1 - t0) * 1000.0, len(chunk_data)
        )

        yield chunk_data
        del chunk_data  # Free yielded data reference

# Initialize a new state dictionary for a chunked upload session
def chunked_upload_session_create(
    username: str,
    folder: str,
    stored_name: str,
    file_key: bytes,
    log_username: str,
    log_file_id: str,
    nominal_plain_chunk_size: int,
) -> dict[str, Any]:
    wt = _worker_pid_thread()
    prefix = chunked_layout_prefix(username, folder, stored_name) + "/"
    logger.info(
        "chunked_upload_start username=%s file_id=%s nominal_plain_chunk=%s pid=%s thread=%s",
        log_username,
        log_file_id,
        nominal_plain_chunk_size,
        wt["pid"],
        wt["thread"],
    )
    return {
        "username": username,
        "folder": folder,
        "stored_name": stored_name,
        "file_key": file_key,
        "log_username": log_username,
        "log_file_id": log_file_id,
        "nominal_plain_chunk_size": nominal_plain_chunk_size,
        "prefix": prefix,
        "chunk_idx": 0,
        "plain_total": 0,
        "uploaded_keys": [],
        "wt": wt,
    }

# Encrypt and upload a single plaintext chunk during an active session
def chunked_upload_session_add_plain_chunk(state: dict[str, Any], plain: bytes) -> int:
    if not plain:
        return 0
    wt = state["wt"]
    idx = state["chunk_idx"]
    username = state["username"]
    folder = state["folder"]
    stored_name = state["stored_name"]
    file_key = state["file_key"]

    enc_blob = encrypt_bytes_for_storage(plain, file_key)
    ck_key = chunk_b2_key(username, folder, stored_name, idx)
    log_extra = {
        "username": state["log_username"],
        "file_id": state["log_file_id"],
        "chunk_index": idx,
        "pid": wt["pid"],
        "thread": wt["thread"],
    }
    upload_bytes_to_b2_with_retries(enc_blob, ck_key, log_extra)
    state["uploaded_keys"].append(ck_key)
    state["plain_total"] += len(plain)
    state["chunk_idx"] = idx + 1
    return len(enc_blob)

# Finalize a chunked upload by creating and uploading the manifest
def chunked_upload_session_finalize(state: dict[str, Any]) -> tuple[int, str, int]:
    wt = state["wt"]
    username = state["username"]
    folder = state["folder"]
    stored_name = state["stored_name"]
    file_key = state["file_key"]
    nominal = state["nominal_plain_chunk_size"]
    plain_total = state["plain_total"]
    chunk_count = state["chunk_idx"]

    if plain_total <= 0 or chunk_count <= 0:
        raise ValueError("empty_video_upload")

    manifest = build_manifest_v1(plain_total, nominal, chunk_count)
    if not manifest_plaintext_matches_chunks(manifest):
        raise ValueError("manifest_math_error")

    man_json = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
    enc_manifest = encrypt_bytes_for_storage(man_json, file_key)
    man_key = manifest_b2_key(username, folder, stored_name)
    upload_bytes_to_b2_with_retries(
        enc_manifest,
        man_key,
        {
            "username": state["log_username"],
            "file_id": state["log_file_id"],
            "chunk_index": -1,
            "pid": wt["pid"],
            "thread": wt["thread"],
        },
    )

    logger.info(
        "chunked_upload_complete username=%s file_id=%s plaintext_bytes=%s chunks=%s pid=%s thread=%s",
        state["log_username"],
        state["log_file_id"],
        plain_total,
        chunk_count,
        wt["pid"],
        wt["thread"],
    )
    return plain_total, man_key, len(enc_manifest)

# Abort a chunked upload session and clean up uploaded chunks
def chunked_upload_session_abort(state: dict[str, Any]) -> None:
    wt = state["wt"]
    logger.error(
        "chunked_upload_abort_cleanup username=%s file_id=%s partial_chunks=%s pid=%s thread=%s",
        state["log_username"],
        state["log_file_id"],
        state["chunk_idx"],
        wt["pid"],
        wt["thread"],
    )
    delete_b2_objects_with_prefix(state["prefix"])

# Setup and return response details for a chunked byte stream
def prepare_chunked_byte_stream(
    *,
    username: str,
    folder: str,
    stored_name: str,
    manifest: dict[str, Any],
    file_key: bytes,
    range_header: Optional[str],
    media_type: str,
    attachment_filename: Optional[str] = None,
) -> tuple[int, dict[str, str], Iterator[bytes]]:
    pt_size = int(manifest["plaintext_size"])
    if pt_size <= 0:
        raise ValueError("invalid_plaintext_size")

    headers: dict[str, str] = {
        "Content-Type": media_type,
        "Accept-Ranges": "bytes",
    }
    if attachment_filename:
        safe = attachment_filename.replace('"', "")
        headers["Content-Disposition"] = f'attachment; filename="{safe}"'

    if not range_header:
        status = 200
        start, end = 0, pt_size - 1
    else:
        m = re.match(r"bytes=(\d*)-(\d*)", range_header.strip())
        if not m:
            raise ValueError("bad_range_header")
        start = int(m.group(1)) if m.group(1) else 0
        end = int(m.group(2)) if m.group(2) else pt_size - 1
        if start >= pt_size:
            raise ValueError("range_not_satisfiable")
        end = min(end, pt_size - 1)
        if start > end:
            raise ValueError("bad_range_span")
        status = 206
        headers["Content-Range"] = f"bytes {start}-{end}/{pt_size}"

    seg_len = end - start + 1
    headers["Content-Length"] = str(seg_len)

    iterator = iter_plaintext_chunks_streaming(
        username,
        folder,
        stored_name,
        manifest,
        file_key,
        start,
        end,
    )
    return status, headers, iterator
