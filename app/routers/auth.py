"""
Authentication routes for login, logout, and registration.
"""
from __future__ import annotations

import os
import shutil

from fastapi import APIRouter, BackgroundTasks, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
import bcrypt
from werkzeug.security import check_password_hash

import config
from app.core.dependencies import run_sync
from app.core.security import flash, get_flashed_messages, is_admin, require_login
from app.core.templates import templates

router = APIRouter()

# Verify a password against a stored hash
def _verify_stored_password(password: str, stored_hash: str) -> tuple[bool, bool]:
    if not stored_hash:
        return False, False
    try:
        if stored_hash.startswith("$2b$") or stored_hash.startswith("$2a$") or stored_hash.startswith("$2y$"):
            if bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8")):
                return True, False
    except Exception:
        pass
    try:
        if check_password_hash(stored_hash, password):
            return True, True
    except (ValueError, TypeError):
        pass
    return False, False

# Load all users from the database
def _load_users():
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.users import list_users
    else:
        from app.models.users import list_users
    try:
        return list_users()
    except Exception as e:
        print(f"Supabase load_users error: {e}")
        return {}

# Get storage usage for a specific user
def _get_user_storage(username: str):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_user_storage_usage
    else:
        from app.services.storage import get_user_storage_usage
    return get_user_storage_usage(username)

# Get overall bucket usage
def _get_bucket_usage():
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import get_bucket_usage
    else:
        from app.services.misc import get_bucket_usage
    return get_bucket_usage()

# Get egress bandwidth usage
def _get_egress():
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.storage import get_egress_usage
    else:
        from app.services.storage import get_egress_usage
    return get_egress_usage()

# Get storage usage for all users
def _get_all_storage(users):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.misc import get_all_users_storage_usage
    else:
        from app.services.misc import get_all_users_storage_usage
    return get_all_users_storage_usage(users)

# Ensure a user has E2EE keys generated
def _ensure_e2ee(username: str, password: str):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import ensure_user_e2ee_keys
    else:
        from app.services.crypto import ensure_user_e2ee_keys
    ensure_user_e2ee_keys(username, password)

# Derive a master key from a username and password
def _derive_key(username: str, password: str) -> bytes:
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.crypto import derive_key
    else:
        from app.services.crypto import derive_key
    return derive_key(username, password)

# Add or update a user in the database
def _upsert_user(username: str, pw_hash: str):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.users import upsert_user
    else:
        from app.models.users import upsert_user
    upsert_user(username, pw_hash)

# Delete a user from the database
def _delete_user(username: str):
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.models.users import delete_user
    else:
        from app.models.users import delete_user
    delete_user(username)

# Remove preview cache files whose source file records no longer exist
def _cleanup_orphan_preview_cache():
    if getattr(config, 'LOCAL_MODE', False):
        from app.offline.services.cache import cleanup_orphan_preview_cache
    else:
        from app.services.cache import cleanup_orphan_preview_cache
    return cleanup_orphan_preview_cache()

# Display the administrator control panel
@router.get("/admin/panel", response_class=HTMLResponse)
async def admin_panel(request: Request):
    if not is_admin(request):
        return RedirectResponse(url="/login", status_code=302)

    users, bucket_usage, storage_usage = await run_sync(
        lambda: (
            _load_users(),
            _get_bucket_usage(),
            _get_all_storage(_load_users()),
        )
    )
    egress_usage = await run_sync(_get_egress)

    return templates.TemplateResponse(
        "admin_panel.html",
        {
            "request": request,
            "users": users,
            "active_user": request.session.get("username"),
            "bucket_usage": bucket_usage,
            "storage_usage": storage_usage,
            "egress_usage": egress_usage,
            "messages": get_flashed_messages(request),
        },
    )

# Remove a user and their local files
@router.post("/admin/remove_user")
async def admin_remove_user(request: Request, username: str = Form(...)):
    if not is_admin(request):
        return RedirectResponse(url="/login", status_code=302)

    users = await run_sync(_load_users)
    if username in users:
        await run_sync(_delete_user, username)
        user_folder = os.path.join(config.USERS_DIR, username)
        if os.path.exists(user_folder):
            await run_sync(shutil.rmtree, user_folder)

    return RedirectResponse(url="/admin/panel", status_code=302)

# Immediately shut down the server
@router.post("/admin/force_shutdown")
async def admin_force_shutdown(request: Request):
    if not is_admin(request):
        return RedirectResponse(url="/login", status_code=302)
    os._exit(0)

# Display the registration page
@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})

# Handle new user registration
@router.post("/register")
async def register_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    users = await run_sync(_load_users)

    if username == config.ADMIN_USER:
        return templates.TemplateResponse(
            "register.html",
            {"request": request, "error": "This username is reserved"},
        )
    if username in users:
        return templates.TemplateResponse(
            "register.html",
            {"request": request, "error": "Username already exists"},
        )

    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    await run_sync(_upsert_user, username, pw_hash)
    await run_sync(_ensure_e2ee, username, password)

    user_folder = os.path.join(config.USERS_DIR, username)
    os.makedirs(os.path.join(user_folder, "encrypted"), exist_ok=True)
    os.makedirs(os.path.join(user_folder, "decrypted"), exist_ok=True)

    return RedirectResponse(url="/login", status_code=302)

# Display the login page
@router.get("/login", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "messages": get_flashed_messages(request)},
    )

# Handle user login and session creation
@router.post("/login")
@router.post("/")
async def login_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):

    if username == config.ADMIN_USER and password == config.ADMIN_PASSWORD:
        request.session.clear()
        request.session["username"] = config.ADMIN_USER
        return RedirectResponse(url="/admin/panel", status_code=302)

    users = await run_sync(_load_users)
    ok, upgrade_hash = False, False
    if username in users:
        ok, upgrade_hash = _verify_stored_password(password, users[username]["password"])

    if ok:
        if upgrade_hash:
            await run_sync(_upsert_user, username, bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"))

        request.session["username"] = username
        request.session["password"] = password

        key = await run_sync(_derive_key, username, password)
        user_folder = os.path.join(config.USERS_DIR, username)
        os.makedirs(os.path.join(user_folder, "encrypted"), exist_ok=True)
        os.makedirs(os.path.join(user_folder, "decrypted"), exist_ok=True)


        await run_sync(_ensure_e2ee, username, password)
        removed_cache_files = await run_sync(_cleanup_orphan_preview_cache)
        if removed_cache_files:
            print(f"Cache cleanup removed {removed_cache_files} orphan preview file(s).")

        return RedirectResponse(url="/dashboard", status_code=302)

    return templates.TemplateResponse(
        "login.html",
        {"request": request, "error": "Invalid username or password"},
    )

# Log out the user and clear their session
@router.get("/logout")
async def logout(request: Request):
    username = request.session.get("username")
    if username and username != config.ADMIN_USER:
        dec_dir = os.path.join(config.USERS_DIR, username, "decrypted")
        if os.path.exists(dec_dir):
            await run_sync(_wipe_dir, dec_dir)
    request.session.clear()
    return RedirectResponse(url="/login", status_code=302)

# Completely remove all files and folders in a directory
def _wipe_dir(path: str):
    for root, dirs, files in os.walk(path, topdown=False):
        for f in files:
            try:
                os.remove(os.path.join(root, f))
            except Exception:
                pass
        for d in dirs:
            try:
                os.rmdir(os.path.join(root, d))
            except Exception:
                pass
