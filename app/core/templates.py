"""
app/core/templates.py

Single Jinja2Templates instance for the whole application.
"""
from fastapi.templating import Jinja2Templates
import config

templates = Jinja2Templates(directory=config.TEMPLATE_DIR)
