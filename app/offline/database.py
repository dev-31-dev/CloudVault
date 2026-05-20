import sqlite3
import os
import config
from datetime import datetime, timezone

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def get_db_path() -> str:
    return os.path.join(config.DATA_DIR, "cloudvault_offline.db")

def get_connection():
    # SQLite connection factory
    db_path = get_db_path()
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_offline_db():
    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Create users table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            role TEXT DEFAULT 'user',
            public_key TEXT,
            encrypted_private_key TEXT,
            private_key_salt TEXT,
            updated_at TEXT
        )
        ''')

        # Create files table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_username TEXT,
            stored_name TEXT,
            original_name TEXT,
            folder TEXT,
            size_bytes INTEGER,
            mime_type TEXT,
            storage_prefix TEXT,
            manifest_key TEXT,
            preview_key TEXT,
            chunk_count INTEGER,
            preview_ext TEXT,
            updated_at TEXT,
            UNIQUE(owner_username, folder, stored_name)
        )
        ''')

        # Create file_keys_sync table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS file_keys_sync (
            owner_username TEXT,
            stored_name TEXT,
            folder TEXT,
            username TEXT,
            encrypted_file_key TEXT,
            access_role TEXT,
            UNIQUE(owner_username, folder, stored_name, username)
        )
        ''')

        conn.commit()
    finally:
        conn.close()
