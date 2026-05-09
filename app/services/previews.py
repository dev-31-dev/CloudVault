import os

from flask import request

from config import cache_dir
from app.services.crypto import derive_key, encrypt_file
from app.services.storage import upload_cache_to_b2


def save_client_preview(index, hashed_name):
    preview = request.files.get(f"preview_{index}")
    preview_kind = request.form.get(f"preview_kind_{index}")
    suffixes = {
        "image": "_thumb.jpg.e",
        "video": "_strip.jpg.e",
    }

    if not preview or preview_kind not in suffixes:
        return

    temp_path = os.path.join(cache_dir, f"{hashed_name}_{preview_kind}.upload.jpg")
    encrypted_name = hashed_name + suffixes[preview_kind]
    encrypted_path = os.path.join(cache_dir, encrypted_name)

    try:
        os.makedirs(cache_dir, exist_ok=True)
        preview.save(temp_path)
        cache_key = derive_key("cache", "vault")
        encrypt_file(temp_path, cache_key, encrypted_path)
        upload_cache_to_b2(encrypted_name)
        print(f"Saved client-generated preview: {encrypted_name}")
        return suffixes[preview_kind]
    except Exception as e:
        print(f"Client preview save failed for {hashed_name}: {e}")
        return None
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
