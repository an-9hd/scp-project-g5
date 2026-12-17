#!/usr/bin/env python3
"""
kcommon.py - shared helpers for the Kerberos-style protocol (Group 05).

All cryptography comes from the `cryptography` library (AES-GCM, scrypt, HKDF).
No primitive is implemented by hand (SR01).

Read PROTOCOL.md first: every function here supports one idea from it.
"""
import base64
import json
import logging
import os
import socketserver
import struct
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ---------------------------------------------------------------------------
# Protocol parameters (must match PROTOCOL.md, section 3)
# ---------------------------------------------------------------------------
FRESHNESS_WINDOW = 60        # seconds: a timestamp older/newer than this is refused
TGT_LIFETIME = 10 * 3600     # seconds
ST_LIFETIME = 5 * 60         # seconds
TGS_NAME = "krbtgt"          # name of the ticket-granting service
SERVICE_NAME = "svc-web-hq"  # the protected service on web-hq
NONCE_LEN = 16               # bytes
MAX_MSG = 64 * 1024          # maximum size of one protocol message

# The ONLY error the network ever sees. It never says which check failed.
GENERIC_ERROR = {"error": "AUTH_FAILED"}

log = logging.getLogger("krb")


class AuthError(Exception):
    """Any authentication failure.

    The text of the exception goes to the LOCAL log only. It is never sent
    over the network, so an attacker cannot learn which check failed.
    """


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text) -> bytes:
    if not isinstance(text, str):
        raise AuthError("expected a base64 string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except ValueError:
        raise AuthError("bad base64")


def new_nonce() -> str:
    """A fresh random nonce (16 random bytes, base64)."""
    return b64e(os.urandom(NONCE_LEN))


def parse_nonce(text) -> bytes:
    raw = b64d(text)
    if len(raw) != NONCE_LEN:
        raise AuthError("bad nonce length")
    return raw


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------
def derive_user_key(password: str, principal: str) -> bytes:
    """K_c: the user's long-term key, derived from the password with scrypt.

    scrypt is deliberately slow and memory-hungry, so guessing passwords
    offline (from a captured message) is expensive. The key is never sent.
    """
    salt = b"AABU-SCP-g05:" + principal.encode("utf-8")
    kdf = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def hkdf(secret: bytes, info: str, salt: bytes) -> bytes:
    """HKDF-SHA256: turn a secret into a 32-byte key for ONE purpose.

    `info` is a label that names the purpose, so the key made for one purpose
    can never be used for another.
    """
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=info.encode("utf-8")
    ).derive(secret)


def key_fingerprint(key: bytes) -> str:
    """Short hash of a key, safe to print. Used to show both sides share a key."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"fingerprint|" + key)
    return digest.finalize().hex()[:16]


# ---------------------------------------------------------------------------
# Authenticated encryption (AES-256-GCM)
# ---------------------------------------------------------------------------
def seal(key: bytes, obj: dict, aad: str) -> str:
    """Encrypt + authenticate a dict.

    `aad` (associated data) is NOT encrypted but IS authenticated: if it
    differs at decryption time, decryption fails. We use it to bind each
    ciphertext to its context (message type, principals, nonce), so a
    ciphertext cannot be moved to another message or another request.
    """
    nonce = os.urandom(12)  # fresh random 96-bit nonce for every message
    plaintext = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad.encode("utf-8"))
    return b64e(nonce + ciphertext)


def unseal(key: bytes, blob, aad: str) -> dict:
    """Decrypt + verify. Any problem (wrong key, tampering, wrong aad) -> AuthError."""
    raw = b64d(blob)
    if len(raw) < 12 + 16:
        raise AuthError("ciphertext too short")
    try:
        plaintext = AESGCM(key).decrypt(raw[:12], raw[12:], aad.encode("utf-8"))
        obj = json.loads(plaintext)
    except Exception:
        raise AuthError("decryption/authentication failed")
    if not isinstance(obj, dict):
        raise AuthError("unexpected plaintext")
    return obj


# ---------------------------------------------------------------------------
# Replay cache
# ---------------------------------------------------------------------------
class ReplayCache:
    """Remembers what was already accepted, so the same message is refused twice.

    An entry has to be kept only while its timestamp could still pass the
    freshness check, i.e. until timestamp + window. After that the timestamp
    check alone refuses the message, so the entry can be dropped.
    """

    def __init__(self, window: int = FRESHNESS_WINDOW):
        self.window = window
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_add(self, key: tuple, timestamp: int) -> bool:
        """True if `key` is new (and now remembered); False if it is a replay."""
        now = time.time()
        with self._lock:
            for k, expires in list(self._seen.items()):
                if expires < now:
                    del self._seen[k]
            if key in self._seen:
                return False
            self._seen[key] = timestamp + self.window
            return True


def check_fresh(timestamp) -> None:
    """Refuse timestamps outside the freshness window."""
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        raise AuthError("timestamp is not an integer")
    if abs(int(time.time()) - timestamp) > FRESHNESS_WINDOW:
        raise AuthError("timestamp outside the freshness window")


def check_ticket_valid(ticket: dict) -> None:
    """Refuse expired tickets (iat = issued-at, life = lifetime in seconds)."""
    iat, life = ticket.get("iat"), ticket.get("life")
    if not isinstance(iat, int) or not isinstance(life, int):
        raise AuthError("malformed ticket")
    now = int(time.time())
    if iat > now + FRESHNESS_WINDOW or now > iat + life:
        raise AuthError("ticket expired or not yet valid")


# ---------------------------------------------------------------------------
# Network framing: 4-byte length + JSON
# ---------------------------------------------------------------------------
def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def send_msg(sock, obj: dict) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock) -> dict:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_MSG:
        raise AuthError("message too large")
    obj = json.loads(_recv_exact(sock, length))
    if not isinstance(obj, dict):
        raise AuthError("message is not an object")
    return obj


def parse_addr(text: str):
    host, port = text.rsplit(":", 1)
    return host, int(port)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_server(host: str, port: int, handle_connection):
    """A threaded TCP server. handle_connection(sock, peer) is called per client."""

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            try:
                handle_connection(self.request, self.client_address)
            except Exception as exc:  # a bad client must never crash the server
                log.info("connection from %s ended: %s", self.client_address[0],
                         type(exc).__name__)

    return _Server((host, port), Handler)
