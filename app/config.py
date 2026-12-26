"""Central configuration. Secrets come from the environment (see .env.example)."""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def require_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing environment variable {name}. See .env.example.")
    return value


# Flask
SECRET_KEY = require_env("FLASK_SECRET_KEY")
# Set to true when serving through HTTPS.
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

# Sessions and monitoring (intervals in seconds)
SESSION_TIMEOUT = timedelta(hours=1)
ADMIN_SESSION_TIMEOUT = timedelta(minutes=30)
VERIFICATION_INTERVAL = 30
MONITOR_REFRESH_INTERVAL = 2

# SOC administrator
SOC_ADMIN_USERNAME = os.environ.get("SOC_ADMIN_USERNAME", "socadmin")
SOC_ADMIN_PASSWORD_HASH = os.environ.get("SOC_ADMIN_PASSWORD_HASH") or generate_password_hash(
    require_env("SOC_ADMIN_PASSWORD")
)
SOC_ADMIN_TOTP_KEY = "soc_admin"

# FreeRADIUS
RADIUS_SERVER = os.environ.get("RADIUS_SERVER", "127.0.0.1")
RADIUS_PORT = int(os.environ.get("RADIUS_PORT", "1812"))
RADIUS_SECRET = require_env("RADIUS_SECRET").encode()
RADIUS_DICTIONARY = str(BASE_DIR / "radius_dictionary")
RADIUS_AVAILABLE = True  # Static flag: the server is not actively probed.

# Files
LOG_FILE = str(BASE_DIR / "ztna_access.log")
TOTP_FILE = str(BASE_DIR / "totp_secrets.json")
