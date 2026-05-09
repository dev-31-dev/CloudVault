"""
app/__init__.py

FastAPI application factory with async lifespan management.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

import config
from app.core.dependencies import init_supabase, init_b2_session, _patch_config_globals

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Startup:
      1. Initialise Supabase client (sync, but only done once)
      2. Initialise aioboto3 session
      3. Patch legacy config.supabase / config.s3_client so existing
         service/model code works without modification.
      4. Fire background startup sync to B2.
    Shutdown:
      • (graceful — nothing explicit needed for supabase-py / aioboto3)
    """

    init_supabase()
    init_b2_session()
    _patch_config_globals()

    import asyncio
    if config.B2_BUCKET_NAME and config.B2_KEY_ID:
        async def _bg_sync():
            from app.core.dependencies import run_sync
            from app.services.sync import sync_local_to_b2
            try:
                result = await run_sync(sync_local_to_b2)
                print(
                    f"Startup sync: {result.get('uploaded', 0)} new, "
                    f"{result.get('skipped', 0)} skipped, "
                    f"{result.get('errors', 0)} errors."
                )
            except Exception as exc:
                print(f"Startup sync failed: {exc}")

        asyncio.create_task(_bg_sync())

    yield

    print("CloudVault shutting down.")

def create_app() -> FastAPI:
    app = FastAPI(
        title="CloudVault",
        description="Async encrypted cloud storage",
        version="2.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        SessionMiddleware,
        secret_key=config.SECRET_KEY,
        session_cookie="cv_session",
        max_age=60 * 60 * 24 * 7,  
        https_only=False,          
        same_site="lax",
    )

    app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")

    from app.routers import auth, dashboard, files, shares

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(files.router)
    app.include_router(shares.router)

    return app
