"""Create TOTP secrets for users who lack one. Run: python -m scripts.create_totp_secrets"""

import pyotp

from app.services.totp import TOTP_SECRETS, save_totp_secrets
from app.users import USERS

for username in USERS:
    if username not in TOTP_SECRETS:
        secret = pyotp.random_base32()
        TOTP_SECRETS[username] = {"secret": secret}
        uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="QUEST ZTNA")
        print(f"{username}: {uri}")

save_totp_secrets()
