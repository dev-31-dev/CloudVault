"""
Database operations for user accounts in SQLite (Offline Mode).
"""
from config import ADMIN_USER
from app.offline.database import get_connection, utc_now
import logging

logger = logging.getLogger(__name__)

# Create or update a user record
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
    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Check if user exists
        cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
        exists = cursor.fetchone()

        if exists:
            # Update
            updates = ["password_hash = ?", "role = ?", "updated_at = ?"]
            params = [password_hash, role, now]

            if public_key is not None:
                updates.append("public_key = ?")
                params.append(public_key)
            if encrypted_private_key is not None:
                updates.append("encrypted_private_key = ?")
                params.append(encrypted_private_key)
            if private_key_salt is not None:
                updates.append("private_key_salt = ?")
                params.append(private_key_salt)

            params.append(username)
            query = f"UPDATE users SET {', '.join(updates)} WHERE username = ?"
            cursor.execute(query, params)
        else:
            # Insert
            cursor.execute('''
                INSERT INTO users
                (username, password_hash, role, public_key, encrypted_private_key, private_key_salt, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (username, password_hash, role, public_key, encrypted_private_key, private_key_salt, now))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite upsert_user error: {e}")
    finally:
        conn.close()

# Create a new user
def create_user(username, password_hash, role="user", public_key=None,
                encrypted_private_key=None, private_key_salt=None):
    upsert_user(username, password_hash, role, public_key, encrypted_private_key, private_key_salt)

# Get a user record by username
def get_user(username):
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return dict(row) if row else None
    except Exception as e:
        logger.error(f"SQLite get_user error: {e}")
        return None
    finally:
        conn.close()

# List all users except the administrator
def list_users():
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username, password_hash FROM users WHERE username != ? ORDER BY username", (ADMIN_USER,))
        rows = cursor.fetchall()
        return {row["username"]: {"password": row["password_hash"]} for row in rows}
    except Exception as e:
        logger.error(f"SQLite list_users error: {e}")
        return {}
    finally:
        conn.close()

# Update cryptographic keys for a user
def update_user_keys(username, public_key, encrypted_private_key, private_key_salt):
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE users
            SET public_key = ?, encrypted_private_key = ?, private_key_salt = ?, updated_at = ?
            WHERE username = ?
        ''', (public_key, encrypted_private_key, private_key_salt, utc_now(), username))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite update_user_keys error: {e}")
    finally:
        conn.close()

# Delete a user record
def delete_user(username):
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM users WHERE username = ?", (username,))
        conn.commit()
    except Exception as e:
        logger.error(f"SQLite delete_user error: {e}")
    finally:
        conn.close()
