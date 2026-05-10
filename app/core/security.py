"""
Session helpers and authentication guards.
"""
from __future__ import annotations

from typing import Optional

from fastapi import Request
from fastapi.responses import RedirectResponse

import config

# Add a flash message to the current session
def flash(request: Request, message: str, category: str = "info") -> None:
    messages: list = request.session.setdefault("_flash", [])
    messages.append({"message": message, "category": category})

# Get all flash messages from the session and clear them
def get_flashed_messages(request: Request) -> list[dict]:
    return request.session.pop("_flash", [])

# Get the username of the currently logged-in user
def get_current_user(request: Request) -> Optional[str]:
    return request.session.get("username")

# Check if the user is logged in, redirect to login page if not
def require_login(request: Request) -> Optional[RedirectResponse]:
    if "username" not in request.session:
        return RedirectResponse(url="/login", status_code=302)
    return None

# Check if the currently logged-in user is an administrator
def is_admin(request: Request) -> bool:
    return request.session.get("username") == config.ADMIN_USER
