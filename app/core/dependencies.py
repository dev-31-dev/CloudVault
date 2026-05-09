"""
app/core/dependencies.py

Provides async-safe, request-scoped (and app-scoped) dependencies.

Clients initialised here:
  • Supabase  — sync client, wrapped in thread-pool where needed
  • aioboto3  — async S3 session / client for B2
"""
from __future__ import annotations

import asyncio
import functools
from typing import AsyncGenerator, Optional

import aioboto3
from botocore.config import Config
from supabase import create_client, Client

import config

_supabase_client: Optional[Client] = None
_b2_session: Optional[aioboto3.Session] = None

def init_supabase() -> Optional[Client]:
    global _supabase_client
    if (
        config.SUPABASE_URL
        and config.SUPABASE_KEY
        and config.SUPABASE_URL != "your_project_url_here"
    ):
        try:
            _supabase_client = create_client(config.SUPABASE_URL, config.SUPABASE_KEY)
            print("OK  Supabase client initialised.")
        except Exception as exc:
            print(f"WARN  Supabase init failed: {exc}")
    return _supabase_client

def get_supabase() -> Optional[Client]:
    """Return the global supabase client (may be None if not configured)."""
    return _supabase_client

def init_b2_session() -> Optional[aioboto3.Session]:
    global _b2_session
    if (
        config.B2_ENDPOINT
        and config.B2_KEY_ID
        and config.B2_APPLICATION_KEY
        and config.B2_BUCKET_NAME
        and config.B2_ENDPOINT != "https://your-endpoint-url-here"
    ):
        _b2_session = aioboto3.Session()
        print("OK  aioboto3 B2 session ready.")
    return _b2_session

def get_b2_session() -> Optional[aioboto3.Session]:
    return _b2_session

def b2_client_context():
    """
    Usage::

        async with b2_client_context() as s3:
            await s3.upload_file(...)
    """
    session = get_b2_session()
    if session is None:
        return None
    return session.client(
        service_name="s3",
        endpoint_url=config.B2_ENDPOINT,
        aws_access_key_id=config.B2_KEY_ID,
        aws_secret_access_key=config.B2_APPLICATION_KEY,
        config=Config(signature_version="s3v4"),
    )

def _patch_config_globals():
    """Called once during lifespan after clients are ready."""
    import config as _cfg
    import boto3
    from botocore.config import Config as _Config

    _cfg.supabase = _supabase_client  

    if (
        config.B2_ENDPOINT
        and config.B2_KEY_ID
        and config.B2_APPLICATION_KEY
        and config.B2_BUCKET_NAME
        and config.B2_ENDPOINT != "https://your-endpoint-url-here"
    ):
        try:
            _cfg.s3_client = boto3.client(  
                service_name="s3",
                endpoint_url=config.B2_ENDPOINT,
                aws_access_key_id=config.B2_KEY_ID,
                aws_secret_access_key=config.B2_APPLICATION_KEY,
                config=_Config(signature_version="s3v4"),
            )
            print("OK  Sync boto3 B2 client ready (for legacy service layer).")
        except Exception as exc:
            print(f"WARN  Sync boto3 init failed: {exc}")
            _cfg.s3_client = None  
    else:
        _cfg.s3_client = None  

async def run_sync(func, *args, **kwargs):
    """Run a blocking (sync) function in the default thread-pool executor."""
    loop = asyncio.get_event_loop()
    if kwargs:
        func = functools.partial(func, **kwargs)
    return await loop.run_in_executor(None, func, *args)
