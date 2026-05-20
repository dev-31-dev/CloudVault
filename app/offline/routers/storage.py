"""
Local-mode storage endpoints that stand in for cloud presigned URLs.
"""
from __future__ import annotations

import os
import re

from fastapi import APIRouter, Request
from fastapi.responses import Response

import config

router = APIRouter()


def _local_object_path(object_key: str, username: str) -> str:
    object_key = (object_key or "").replace("\\", "/").lstrip("/")
    expected_prefix = f"{username}/encrypted/"
    if not object_key.startswith(expected_prefix):
        raise ValueError("forbidden_storage_key")
    if "\x00" in object_key or re.search(r"(^|/)\.\.(/|$)", object_key):
        raise ValueError("invalid_storage_key")

    root = os.path.abspath(config.USERS_DIR)
    path = os.path.abspath(os.path.join(root, *object_key.split("/")))
    if os.path.commonpath([root, path]) != root:
        raise ValueError("invalid_storage_key")
    return path


@router.put("/api/offline/presigned/{object_key:path}")
async def put_local_presigned_object(request: Request, object_key: str):
    username = request.session.get("username")
    if not username:
        return Response("Unauthorized", status_code=401)

    try:
        local_path = _local_object_path(object_key, username)
    except ValueError:
        return Response("Forbidden", status_code=403)

    body = await request.body()
    os.makedirs(os.path.dirname(local_path), exist_ok=True)
    with open(local_path, "wb") as fh:
        fh.write(body)
    return Response(status_code=200)


@router.get("/api/offline/presigned/{object_key:path}")
async def get_local_presigned_object(request: Request, object_key: str):
    username = request.session.get("username")
    if not username:
        return Response("Unauthorized", status_code=401)

    try:
        local_path = _local_object_path(object_key, username)
    except ValueError:
        return Response("Forbidden", status_code=403)

    if not os.path.isfile(local_path):
        return Response("Not found", status_code=404)

    file_size = os.path.getsize(local_path)
    headers = {"Accept-Ranges": "bytes"}
    range_header = request.headers.get("Range")
    with open(local_path, "rb") as fh:
        if range_header:
            match = re.match(r"bytes=(\d*)-(\d*)", range_header.strip())
            if not match:
                return Response("Bad range", status_code=400)
            start = int(match.group(1)) if match.group(1) else 0
            end = int(match.group(2)) if match.group(2) else file_size - 1
            if start >= file_size or start > end:
                return Response(
                    "Requested Range Not Satisfiable",
                    status_code=416,
                    headers={"Content-Range": f"bytes */{file_size}"},
                )
            end = min(end, file_size - 1)
            fh.seek(start)
            data = fh.read(end - start + 1)
            headers.update(
                {
                    "Content-Range": f"bytes {start}-{end}/{file_size}",
                    "Content-Length": str(len(data)),
                }
            )
            return Response(data, status_code=206, headers=headers)

        data = fh.read()
    headers["Content-Length"] = str(len(data))
    return Response(data, headers=headers)
