"""
Stub and basic operations for file sharing in offline/local mode.
Sharing between LAN users is not currently supported; these stubs
prevent ImportError while keeping the routers safe.
"""


def create_share_link(*args, **kwargs):
    raise NotImplementedError("Sharing is disabled in LOCAL_MODE")


def get_share(token, *args, **kwargs):
    return None


# Alias used by shares router
def get_share_link(token, *args, **kwargs):
    return None


def list_share_links(*args, **kwargs):
    return []


def delete_share(*args, **kwargs):
    raise NotImplementedError("Sharing is disabled in LOCAL_MODE")


def revoke_share_link(token, username, *args, **kwargs):
    """No-op revoke stub for LOCAL_MODE."""
    pass


def increment_share_counter(token, counter, *args, **kwargs):
    """No-op counter stub for LOCAL_MODE."""
    pass


def get_share_by_token(*args, **kwargs):
    return None


def upsert_share_key(*args, **kwargs):
    pass


def get_share_key(*args, **kwargs):
    return None


def create_link(*args, **kwargs):
    raise NotImplementedError("Link generation is disabled in LOCAL_MODE")


def get_link_by_token(*args, **kwargs):
    return None


def get_file_links(*args, **kwargs):
    return []


def get_folder_links(*args, **kwargs):
    return []


def delete_link(*args, **kwargs):
    raise NotImplementedError("Link deletion is disabled in LOCAL_MODE")
