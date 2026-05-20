"""
config.py — pure settings module.

No framework objects are created here.  All clients (Supabase, S3/B2)
are initialised in app/core/dependencies.py so that they can be
properly torn down in the FastAPI lifespan context.
"""
import os
from dotenv import load_dotenv

load_dotenv()

ADMIN_USER: str = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD: str = os.environ.get("ADMIN_PASSWORD", "change-me")

SECRET_KEY: str = os.environ.get("SECRET_KEY", "dev-only-change-me")
LOCAL_MODE: bool = os.environ.get("LOCAL_MODE", "false").lower() == "true"

def _parse_size(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"Invalid {name}={raw!r}; using default.")
        return default

USER_STORAGE_LIMIT_BYTES: int  = _parse_size("USER_STORAGE_LIMIT_BYTES",  1 * 1024 ** 3)   
TOTAL_STORAGE_LIMIT_BYTES: int = _parse_size("TOTAL_STORAGE_LIMIT_BYTES", 10 * 1024 ** 3)  

# Upload/playback tuning knobs. Override these in .env when needed.
UPLOAD_CHUNK_SIZE_BYTES: int = _parse_size("UPLOAD_CHUNK_SIZE_BYTES", 4 * 1024 * 1024)
PRESIGNED_URL_EXPIRES_SECONDS: int = _parse_size("PRESIGNED_URL_EXPIRES_SECONDS", 3600)
BROWSER_UPLOAD_CONCURRENCY: int = _parse_size("BROWSER_UPLOAD_CONCURRENCY", 4)
BROWSER_PLAYBACK_CONCURRENCY: int = _parse_size("BROWSER_PLAYBACK_CONCURRENCY", 4)

APP_DIR: str = os.path.dirname(os.path.abspath(__file__))

DATA_DIR: str = os.environ.get("DATA_DIR") or (
    "/app/Local_Server" if os.path.exists("/app") else os.path.join(APP_DIR, "local_data")
)

USERS_DIR: str  = os.path.join(DATA_DIR, "users")
CACHE_DIR: str  = os.path.join(DATA_DIR, "cache")
TEMPLATE_DIR: str = os.path.join(APP_DIR, "templates")
STATIC_DIR: str   = os.path.join(APP_DIR, "static")

os.makedirs(USERS_DIR, exist_ok=True)
os.makedirs(CACHE_DIR, exist_ok=True)

SUPABASE_URL: str = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY: str = os.environ.get("SUPABASE_KEY", "")
supabase = None

B2_ENDPOINT: str         = os.environ.get("B2_ENDPOINT", "")
B2_KEY_ID: str           = os.environ.get("B2_KEY_ID", "")
B2_APPLICATION_KEY: str  = os.environ.get("B2_APPLICATION_KEY", "")
B2_BUCKET_NAME: str      = os.environ.get("B2_BUCKET_NAME", "")
B2_REGION: str           = os.environ.get("B2_REGION", "us-east-1")
s3_client = None

users_dir   = USERS_DIR
cache_dir   = CACHE_DIR
app_dir     = APP_DIR
