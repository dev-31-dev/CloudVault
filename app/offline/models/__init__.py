"""
Offline models package.

Exports all model functions so that `from app.offline.models import *`
works correctly in offline service files.
"""
from .files import (
    upsert_file,
    get_file,
    get_file_by_id,
    list_files,
    delete_file,
    delete_files_in_folder,
    move_file,
    rename_file,
    upsert_file_key,
    get_file_key,
)
from .users import (
    upsert_user,
    create_user,
    get_user,
    list_users,
    update_user_keys,
    delete_user,
)
from .shares import (
    create_share_link,
    get_share,
    get_share_link,
    list_share_links,
    delete_share,
    get_share_by_token,
    revoke_share_link,
    increment_share_counter,
    upsert_share_key,
    get_share_key,
    create_link,
    get_link_by_token,
    get_file_links,
    get_folder_links,
    delete_link,
)

__all__ = [
    # files
    "upsert_file", "get_file", "get_file_by_id", "list_files",
    "delete_file", "delete_files_in_folder", "move_file", "rename_file",
    "upsert_file_key", "get_file_key",
    # users
    "upsert_user", "create_user", "get_user", "list_users",
    "update_user_keys", "delete_user",
    # shares
    "create_share_link", "get_share", "get_share_link", "list_share_links",
    "delete_share", "get_share_by_token", "revoke_share_link",
    "increment_share_counter", "upsert_share_key", "get_share_key",
    "create_link", "get_link_by_token", "get_file_links",
    "get_folder_links", "delete_link",
]
