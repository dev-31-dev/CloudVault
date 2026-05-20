"""
Jinja2 template configuration.
"""
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, FileSystemLoader
import config

# Global templates instance
if getattr(config, "LOCAL_MODE", False):
    templates = Jinja2Templates(directory=config.TEMPLATE_DIR)
    templates.env.loader = ChoiceLoader(
        [
            FileSystemLoader(f"{config.TEMPLATE_DIR}/offline"),
            FileSystemLoader(config.TEMPLATE_DIR),
        ]
    )
else:
    templates = Jinja2Templates(directory=config.TEMPLATE_DIR)
