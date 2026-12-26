"""FreeRADIUS authentication."""

import logging
import select
import socket

from pyrad import host
from pyrad.client import Client, Timeout
from pyrad.dictionary import Dictionary
from pyrad.packet import AccessRequest

from ..config import RADIUS_AVAILABLE, RADIUS_DICTIONARY, RADIUS_PORT, RADIUS_SECRET, RADIUS_SERVER

logger = logging.getLogger(__name__)


class RadiusUnavailableError(Exception):
    """Raised when the configured RADIUS server cannot be reached."""


class _SelectPoll:
    def __init__(self):
        self._sockets = []

    def register(self, sock, _event):
        self._sockets.append(sock)

    def unregister(self, sock):
        self._sockets.remove(sock)

    def poll(self, timeout_ms):
        readable, _, _ = select.select(self._sockets, [], [], timeout_ms / 1000)
        return [(sock.fileno(), 1) for sock in readable]


class _CrossPlatformClient(Client):
    def __init__(
        self,
        server,
        authport=1812,
        acctport=1813,
        coaport=3799,
        secret=b"",
        dict=None,
        retries=3,
        timeout=5,
        enforce_ma=False,
    ):
        host.Host.__init__(self, authport, acctport, coaport, dict)
        self.server = server
        self.secret = secret
        self._socket = None
        self.retries = retries
        self.timeout = timeout
        self.enforce_ma = enforce_ma
        self._poll = _SelectPoll()

    def _SocketOpen(self):
        try:
            family = socket.getaddrinfo(self.server, 80)[0][0]
        except OSError:
            family = socket.AF_INET
        if not self._socket:
            self._socket = socket.socket(family, socket.SOCK_DGRAM)
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._poll.register(self._socket, 1)


def create_radius_request(username, password):

    if not RADIUS_AVAILABLE:

        logger.error("RADIUS_ERROR | RADIUS client unavailable")

        return False

    try:

        client = _CrossPlatformClient(
            server=RADIUS_SERVER, secret=RADIUS_SECRET, dict=Dictionary(RADIUS_DICTIONARY)
        )

        client.authport = RADIUS_PORT

        client.timeout = 5

        packet = client.CreateAuthPacket(
            code=AccessRequest, User_Name=username, NAS_Identifier="ZTNA-Flask"
        )

        packet["User-Password"] = packet.PwCrypt(password)

        response = client.SendPacket(packet)

        return response.code == 2

    except Timeout as e:

        logger.error("RADIUS_ERROR | user=%s | server did not respond", username)
        raise RadiusUnavailableError("FreeRADIUS did not respond.") from e

    except OSError as e:

        logger.error("RADIUS_ERROR | user=%s | error=%s", username, e)
        raise RadiusUnavailableError("FreeRADIUS could not be reached.") from e
