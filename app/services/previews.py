"""
app/services/previews.py

Client-generated preview handling. Previews are passed as raw bytes;
this module is framework-agnostic.
"""
import os

from config import CACHE_DIR as cache_dir
from app.services.crypto import derive_key, encrypt_file
from app.services.storage import upload_cache_to_b2

def save_preview_bytes(hashed_name: str, preview_bytes: bytes, preview_kind: str):
    """
    Save a client-supplied preview (image thumbnail or video strip) to the
    local cache (encrypted) and upload to B2.

    Args:
        hashed_name:   stored name of the parent file (no extension)
        preview_bytes: raw bytes of the preview image/video
        preview_kind:  "image" or "video"

    Returns:
        The preview suffix string (e.g. "_thumb.jpg.e") on success, or None.
    """
    suffixes = {
        "image": "_thumb.jpg.e",
        "video": "_strip.jpg.e",
    }
    if not preview_bytes or preview_kind not in suffixes:
        return None

    suffix = suffixes[preview_kind]
    temp_path = os.path.join(cache_dir, f"{hashed_name}_{preview_kind}.upload.jpg")
    encrypted_name = hashed_name + suffix
    encrypted_path = os.path.join(cache_dir, encrypted_name)

    try:
        os.makedirs(cache_dir, exist_ok=True)
        with open(temp_path, "wb") as fh:
            fh.write(preview_bytes)
        cache_key = derive_key("cache", "vault")
        encrypt_file(temp_path, cache_key, encrypted_path)
        upload_cache_to_b2(encrypted_name)
        print(f"Saved client-generated preview: {encrypted_name}")
        return suffix
    except Exception as exc:
        print(f"Client preview save failed for {hashed_name}: {exc}")
        return None
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass

def save_client_preview(index: int, hashed_name: str):
    """Deprecated shim — returns None. Use save_preview_bytes() instead."""
    return None
