"""TOTP secret storage for two-factor authentication."""

import json
import logging
import os
from datetime import datetime

import pyotp

from ..config import SOC_ADMIN_TOTP_KEY, TOTP_FILE


def load_totp_secrets():
    try:
        with open(TOTP_FILE, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        logging.error("TOTP secrets file could not be loaded.")
        return {}


TOTP_SECRETS = load_totp_secrets()


def save_totp_secrets():
    """Persist TOTP secrets used by the demo application."""
    temp_file = TOTP_FILE + ".tmp"
    with open(temp_file, "w") as f:
        json.dump(TOTP_SECRETS, f, indent=2)
    os.replace(temp_file, TOTP_FILE)


def get_soc_admin_totp_secret(create_if_missing=False):
    """Get the SOC administrator TOTP secret.

    SOC_ADMIN_TOTP_SECRET can be supplied as an environment variable.
    Otherwise the secret is read from totp_secrets.json.  On first admin
    password login, create_if_missing=True provisions a new secret.
    """
    env_secret = os.environ.get("SOC_ADMIN_TOTP_SECRET", "").strip()
    if env_secret:
        return env_secret, False

    record = TOTP_SECRETS.get(SOC_ADMIN_TOTP_KEY, {})
    secret = record.get("secret")
    if secret:
        return secret, False

    if not create_if_missing:
        return None, False

    secret = pyotp.random_base32()
    TOTP_SECRETS[SOC_ADMIN_TOTP_KEY] = {
        "secret": secret,
        "created_at": datetime.now().isoformat(),
        "purpose": "SOC monitoring administrator 2FA",
    }
    save_totp_secrets()
    return secret, True
