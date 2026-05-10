"""
Jinja2 template configuration.
"""
from fastapi.templating import Jinja2Templates
import config

# Global templates instance
templates = Jinja2Templates(directory=config.TEMPLATE_DIR)
