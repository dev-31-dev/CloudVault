import os
import sqlite3
from datetime import datetime, timezone
from config import ADMIN_USER, db_path, supabase
from .core import utc_now, get_db

def upsert_user(
    username,
    password_hash,
    role="user",
    public_key=None,
    encrypted_private_key=None,
    private_key_salt=None,
    sync_remote=True,
):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, public_key, encrypted_private_key,
                private_key_salt, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                role = users.role,
                public_key = COALESCE(excluded.public_key, users.public_key),
                encrypted_private_key = COALESCE(excluded.encrypted_private_key, users.encrypted_private_key),
                private_key_salt = COALESCE(excluded.private_key_salt, users.private_key_salt),
                updated_at = excluded.updated_at
            """,
            (
                username,
                password_hash,
                role,
                public_key,
                encrypted_private_key,
                private_key_salt,
                now,
                now,
            ),
        )

    if sync_remote and supabase is not None:
        payload = {
            "username": username,
            "password_hash": password_hash,
            "role": role,
            "updated_at": now,
        }
        if public_key is not None:
            payload["public_key"] = public_key
        if encrypted_private_key is not None:
            payload["encrypted_private_key"] = encrypted_private_key
        if private_key_salt is not None:
            payload["private_key_salt"] = private_key_salt
        try:
            supabase.table("users").upsert(payload, on_conflict="username").execute()
        except Exception as e:
            print(f"Supabase upsert_user error: {e}")

def create_user(username, password_hash, role="user", public_key=None, encrypted_private_key=None, private_key_salt=None):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, public_key, encrypted_private_key,
                private_key_salt, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (username, password_hash, role, public_key, encrypted_private_key, private_key_salt, now, now),
        )

def get_user(username):
    with get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

def list_users():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM users WHERE username != ? ORDER BY username", (ADMIN_USER,)).fetchall()
    return {row["username"]: {"password": row["password_hash"]} for row in rows}

def update_user_keys(username, public_key, encrypted_private_key, private_key_salt):
    now = utc_now()
    with get_db() as conn:
        conn.execute(
            """
            UPDATE users
            SET public_key = ?, encrypted_private_key = ?, private_key_salt = ?, updated_at = ?
            WHERE username = ?
            """,
            (public_key, encrypted_private_key, private_key_salt, now, username),
        )
        user = conn.execute("SELECT password_hash, role FROM users WHERE username = ?", (username,)).fetchone()

    if supabase is not None:
        try:
            payload = {
                "username": username,
                "public_key": public_key,
                "encrypted_private_key": encrypted_private_key,
                "private_key_salt": private_key_salt,
                "updated_at": now,
            }
            if user:
                payload["password_hash"] = user["password_hash"]
                payload["role"] = user["role"]
            supabase.table("users").upsert(payload, on_conflict="username").execute()
        except Exception as e:
            print(f"Supabase update_user_keys error: {e}")

def delete_user(username):
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username = ?", (username,))

