import os
from flask import Flask
from supabase import create_client
import boto3
from botocore.config import Config
from dotenv import load_dotenv

load_dotenv()

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me")

def parse_size_env(name, default):
    raw_value = os.environ.get(name)
    if not raw_value:
        return default
    try:
        return int(raw_value)
    except ValueError:
        print(f"Invalid {name} value {raw_value!r}; using default.")
        return default

USER_STORAGE_LIMIT_BYTES = parse_size_env("USER_STORAGE_LIMIT_BYTES", 1024 * 1024 * 1024)
TOTAL_STORAGE_LIMIT_BYTES = parse_size_env("TOTAL_STORAGE_LIMIT_BYTES", 10 * 1024 * 1024 * 1024)

app_dir = os.path.dirname(os.path.abspath(__file__))

data_dir = os.environ.get("DATA_DIR")
if not data_dir:
    data_dir = "/app/Local_Server" if os.path.exists("/app") else os.path.join(app_dir, "local_data")

template_dir = os.path.join(app_dir, "templates")
static_dir = os.path.join(app_dir, "static")
app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

users_dir = os.path.join(data_dir, "users")
db_path = os.path.join(data_dir, "vault.db")
os.makedirs(users_dir, exist_ok=True)

cache_dir = os.path.join(data_dir, "cache")
os.makedirs(cache_dir, exist_ok=True)

SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY")

supabase = None
if SUPABASE_URL and SUPABASE_KEY and SUPABASE_URL != "your_project_url_here":
    try:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
        print("Supabase client successfully initialized.")
    except Exception as e:
        print(f"Failed to initialize Supabase: {e}")

B2_ENDPOINT = os.environ.get("B2_ENDPOINT")
B2_KEY_ID = os.environ.get("B2_KEY_ID")
B2_APPLICATION_KEY = os.environ.get("B2_APPLICATION_KEY")
B2_BUCKET_NAME = os.environ.get("B2_BUCKET_NAME")

s3_client = None
if B2_ENDPOINT and B2_KEY_ID and B2_APPLICATION_KEY and B2_BUCKET_NAME and B2_ENDPOINT != "https://your-endpoint-url-here":
    try:
        s3_client = boto3.client(
            service_name='s3',
            endpoint_url=B2_ENDPOINT,
            aws_access_key_id=B2_KEY_ID,
            aws_secret_access_key=B2_APPLICATION_KEY,
            config=Config(signature_version='s3v4')
        )
        print("B2 client successfully initialized.")
    except Exception as e:
        print(f"Failed to initialize B2: {e}")
