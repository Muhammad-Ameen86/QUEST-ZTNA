"""Application-layer security evaluation. RADIUS is stubbed, so FreeRADIUS is not tested.

Run from the project root: python -m tests.evaluate
"""

import os
import socket
import tempfile
import threading
from datetime import datetime, timedelta

os.environ.update(FLASK_SECRET_KEY="test-key", SOC_ADMIN_PASSWORD="test-pass", RADIUS_SECRET="test")

import pyotp
from pyrad.dictionary import Dictionary
from pyrad.packet import AccessAccept, AccessRequest, AuthPacket

from app import config, create_app
from app.services.radius import RadiusUnavailableError, _CrossPlatformClient

tmp = tempfile.mkdtemp()
config.TOTP_FILE = os.path.join(tmp, "totp.json")  # never touch real secrets
config.LOG_FILE = os.path.join(tmp, "test.log")
app = create_app()

import app.routes.auth as auth
from app.services.totp import TOTP_SECRETS, get_soc_admin_totp_secret
from app.users import USERS

auth.create_radius_request = lambda username, password: password == "good"
for name in USERS:
    TOTP_SECRETS[name] = {"secret": pyotp.random_base32()}

PATHS = {"Cyber Security": "/cyber", "Finance": "/finance"}
results = {}


def record(case, passed):
    ok, total = results.get(case, (0, 0))
    results[case] = (ok + bool(passed), total + 1)


def code(name):
    return pyotp.TOTP(TOTP_SECRETS[name]["secret"]).now()


def wrong_code(name):
    totp = pyotp.TOTP(TOTP_SECRETS[name]["secret"])
    valid = {totp.at(datetime.now() + timedelta(seconds=30 * step)) for step in range(-2, 3)}
    return next(f"{i:06d}" for i in range(100) if f"{i:06d}" not in valid)


def password_step(name, password="good"):
    client = app.test_client()
    response = client.post("/", data={"username": name, "password": password})
    return client, response.headers["Location"]


def sign_in(name):
    client, _ = password_step(name)
    client.post("/verify-totp", data={"totp_code": code(name)})
    return client


def admin():
    client = app.test_client()
    client.post("/monitoring/login", data={"username": "socadmin", "password": "test-pass"})
    secret = get_soc_admin_totp_secret()[0]
    client.post("/monitoring/verify-2fa", data={"totp_code": pyotp.TOTP(secret).now()})
    return client


def terminate(soc):
    data = soc.get("/monitor-data").get_json()
    with soc.session_transaction() as state:
        token = state["soc_admin_csrf"]
    return soc.post(
        "/monitoring/terminate-session",
        json={"session_id": data["session_id"]},
        headers={"X-CSRF-Token": token},
    )


def radius_udp_round_trip():
    secret = b"test-radius-secret"
    dictionary = Dictionary(config.RADIUS_DICTIONARY)
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def accept_request():
        raw_request, address = server.recvfrom(4096)
        request = AuthPacket(packet=raw_request, dict=dictionary, secret=secret)
        reply = request.CreateReply()
        reply.code = AccessAccept
        server.sendto(reply.ReplyPacket(), address)
        server.close()

    worker = threading.Thread(target=accept_request)
    worker.start()
    client = _CrossPlatformClient(
        server="127.0.0.1", authport=port, secret=secret, dict=dictionary, timeout=1
    )
    response = client.SendPacket(client.CreateAuthPacket(code=AccessRequest, User_Name="admin"))
    client._CloseSocket()
    worker.join(timeout=2)
    return response.code == AccessAccept and not worker.is_alive()


record("RADIUS UDP client works without select.poll", radius_udp_round_trip())

def radius_unavailable(username, password):
    raise RadiusUnavailableError("FreeRADIUS did not respond.")


def sign_in_soc_admin_from_main_page():
    client = app.test_client()
    response = client.post(
        "/",
        data={"username": config.SOC_ADMIN_USERNAME, "password": "test-pass"},
    )
    if response.headers.get("Location") != "/monitoring/verify-2fa":
        return False

    secret, _ = get_soc_admin_totp_secret()
    verified = client.post(
        "/monitoring/verify-2fa",
        data={"totp_code": pyotp.TOTP(secret).now()},
    )
    return (
        verified.headers.get("Location") == "/monitoring"
        and client.get("/monitoring").status_code == 200
    )


auth.create_radius_request = lambda username, password: password == "good"
record(
    "SOC admin signs in from main page without RADIUS",
    sign_in_soc_admin_from_main_page(),
)

auth.create_radius_request = radius_unavailable
unavailable_response = app.test_client().post(
    "/", data={"username": "admin", "password": "dummy-password"}
)
record(
    "RADIUS outage is reported to the user",
    unavailable_response.status_code == 503
    and b"authentication server is unavailable" in unavailable_response.data.lower(),
)
auth.create_radius_request = lambda username, password: password == "good"

soc = admin()
for name, info in USERS.items():
    own = PATHS[info["department"]]
    other = next(p for p in PATHS.values() if p != own)

    record("Rejected password is denied", password_step(name, "bad")[1] == "/denied")

    client, _ = password_step(name)
    client.post("/verify-totp", data={"totp_code": wrong_code(name)})
    record("Wrong TOTP code gives no access", client.get(own).status_code == 302)
    record("Password alone gives no access", password_step(name)[0].get(own).status_code == 302)

    client = sign_in(name)
    record("Own dashboard is allowed", client.get(own).status_code == 200)
    record("Other dashboard is denied", client.get(other).headers.get("Location") == "/denied")

    terminate(soc)
    record("Terminated session is rejected", client.get("/verify-session").status_code == 401)

    client = sign_in(name)
    with client.session_transaction() as state:
        state["login_time"] = (datetime.now() - timedelta(hours=1, seconds=1)).isoformat()
    record("Expired session is rejected", client.get("/verify-session").status_code == 401)

for path in ("/cyber", "/finance", "/session-info", "/verify-session", "/monitoring", "/monitor-data"):
    record("Anonymous request is refused", app.test_client().get(path).status_code in (302, 401))
record(
    "Termination without CSRF token is refused",
    soc.post("/monitoring/terminate-session", json={}).status_code == 403,
)

# Known weaknesses: each entry counts as "1/1" when the weakness is reproduced.
client, _ = password_step("ali")
for _ in range(50):
    client.post("/verify-totp", data={"totp_code": wrong_code("ali")})
client.post("/verify-totp", data={"totp_code": code("ali")})
record("WEAKNESS: 50 wrong TOTP codes cause no lockout", client.get("/finance").status_code == 200)

client = sign_in("ali")
cookie = client.get_cookie("session").value
client.get("/logout")
replay = app.test_client()
replay.set_cookie("session", cookie)
record("WEAKNESS: copied cookie works after logout", replay.get("/finance").status_code == 200)

first, second = sign_in("ali"), sign_in("saad")
terminate(soc)
record("WEAKNESS: earlier session cannot be terminated", first.get("/finance").status_code == 200)

for case, (ok, total) in results.items():
    print(f"{ok:>2}/{total:<3} {case}")
