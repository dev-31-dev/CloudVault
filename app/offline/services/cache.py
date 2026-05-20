"""
Offline cache maintenance.
"""
from __future__ import annotations

import os

import config
from app.offline.database import get_connection

PREVIEW_SUFFIXES = (
    "_thumb.jpg.e",
    "_strip.jpg.e",
    "_grid.jpg.e",
    "_preview.mp4.e",
)


def _active_stored_names() -> set[str]:
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT DISTINCT stored_name FROM files")
        return {row["stored_name"] for row in cursor.fetchall() if row["stored_name"]}
    finally:
        conn.close()


def cleanup_orphan_preview_cache() -> int:
    if not os.path.isdir(config.CACHE_DIR):
        return 0

    active_names = _active_stored_names()
    removed = 0

    for cache_name in os.listdir(config.CACHE_DIR):
        stored_name = None
        for suffix in PREVIEW_SUFFIXES:
            if cache_name.endswith(suffix):
                stored_name = cache_name[: -len(suffix)]
                break
        if not stored_name or stored_name in active_names:
            continue

        cache_path = os.path.join(config.CACHE_DIR, cache_name)
        if not os.path.isfile(cache_path):
            continue
        try:
            os.remove(cache_path)
            removed += 1
        except OSError:
            pass

    return removed
