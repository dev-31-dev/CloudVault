import os
import threading
# Importing controllers registers the @app.route decorators
import app.controllers

from config import app, s3_client
from app.models import init_db
from app.services import load_database_from_supabase, sync_local_to_b2

# Initialize Database
init_db()

# Sync from Supabase on startup
try:
    load_database_from_supabase()
except Exception as e:
    print(f"Failed to load db from supabase on startup: {e}")

# Sync to B2 in background
if s3_client and not os.environ.get('WERKZEUG_RUN_MAIN'):
    def bg_sync():
        print("Running startup sync to B2 in background...")
        try:
            result = sync_local_to_b2()
            print(f"Startup sync: {result.get('uploaded', 0)} new files pushed, {result.get('skipped', 0)} already synced.")
        except Exception as e:
            print(f"Startup sync failed: {e}")
    
    t = threading.Thread(target=bg_sync, daemon=True)
    t.start()

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
