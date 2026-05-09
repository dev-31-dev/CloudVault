"""
run.py — application entrypoint.

Development:  python run.py
Production:   uvicorn run:app --host 0.0.0.0 --port 8000 --workers 4
"""
import uvicorn
from app import create_app

app = create_app()

if __name__ == "__main__":
    uvicorn.run(
        "run:app",
        host="0.0.0.0",
        port=8000,
        reload=True,         
        log_level="info",
    )
