"""VEIL/1 common wire-format helpers.

Frame format (inside the outer TLS connection):
    +-----------+--------+-----------+------------------+
    | stream_id |  type  |  length   |     payload      |
    |   u32 BE  |  u8    |  u32 BE   |  `length` bytes  |
    +-----------+--------+-----------+------------------+
stream_id 0 is the control stream (HELLO / AUTH_OK / PING / PONG / PADDING).
Client-initiated data streams use odd ids, server never initiates streams.
"""
import asyncio
import base64
import hashlib
import hmac
import os
import socket
import struct
import time

VERSION = 1

# Frame types
F_HELLO = 0x01
F_AUTH_OK = 0x02
F_OPEN = 0x03
F_OPEN_OK = 0x04
F_OPEN_FAIL = 0x05
F_DATA = 0x06
F_CLOSE = 0x07
F_WINDOW = 0x08
F_PING = 0x09
F_PONG = 0x0A
F_PADDING = 0x0B
F_UDP_DATA = 0x0C

NET_TCP = 1
NET_UDP = 2

MAX_FRAME = 1 << 20          # hard cap on one frame payload
DATA_CHUNK = 16 * 1024       # DATA frames are fragmented to at most this
INITIAL_WINDOW = 256 * 1024  # per-stream flow-control window (bytes)
WINDOW_CREDIT_AT = 64 * 1024 # receiver returns credit in chunks of this

_HDR = struct.Struct(">IBI")  # stream_id, type, length


def pack_frame(sid: int, ftype: int, payload: bytes = b"") -> bytes:
    return _HDR.pack(sid, ftype, len(payload)) + payload


async def read_frame(readexactly):
    """Read one frame using an async readexactly(n)->bytes callable."""
    hdr = await readexactly(_HDR.size)
    sid, ftype, length = _HDR.unpack(hdr)
    if length > MAX_FRAME:
        raise ValueError(f"frame too large: {length}")
    payload = await readexactly(length) if length else b""
    return sid, ftype, payload


# --------------------------------------------------------------------------
# Address codec:  atyp u8 | addr | port u16 BE
#   atyp 1 = IPv4 (4B), 3 = domain (len u8 + bytes), 4 = IPv6 (16B)
# Same encoding as SOCKS5 / VLESS, deliberately: boring and well understood.
# --------------------------------------------------------------------------

def encode_addr(host: str, port: int) -> bytes:
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack(">H", port)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack(">H", port)
    except OSError:
        pass
    h = host.encode("idna")
    if len(h) > 255:
        raise ValueError("domain too long")
    return b"\x03" + bytes([len(h)]) + h + struct.pack(">H", port)


def decode_addr(buf: bytes, off: int = 0):
    """Return (host, port, next_offset)."""
    atyp = buf[off]
    off += 1
    if atyp == 1:
        host = socket.inet_ntoa(buf[off:off + 4])
        off += 4
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, buf[off:off + 16])
        off += 16
    elif atyp == 3:
        ln = buf[off]
        off += 1
        host = buf[off:off + ln].decode("idna")
        off += ln
    else:
        raise ValueError(f"bad atyp {atyp}")
    port = struct.unpack(">H", buf[off:off + 2])[0]
    return host, port, off + 2


# --------------------------------------------------------------------------
# Padding: length-fingerprint countermeasure.
# Level 0 = off, 1 = pad handshake + small frames, 2 = also random-split
# DATA writes. Padding rides in dedicated F_PADDING frames so receivers
# never have to guess where real data ends (unlike in-band padding schemes
# that need a length field inside every record).
# --------------------------------------------------------------------------

def pad_to_bucket(payload: bytes, lo: int = 256, hi: int = 512) -> bytes:
    target = lo + int.from_bytes(os.urandom(2), "big") % (hi - lo)
    if len(payload) >= target:
        return payload
    return payload + os.urandom(target - len(payload))


def random_padding_frame(level: int) -> bytes:
    if level <= 0:
        return b""
    n = int.from_bytes(os.urandom(1), "big") % (128 if level == 1 else 512)
    return pack_frame(0, F_PADDING, os.urandom(n)) if n else b""


# --------------------------------------------------------------------------
# Resumption token: expiry u64 | session_id 8B | HMAC-SHA256(secret, ...)[:16]
# Lets a reconnecting client prove "I authenticated recently" so the server
# can skip the decoy-delay path and restore the session id. It is NOT a
# substitute for the UUID: HELLO always carries the UUID as well.
# --------------------------------------------------------------------------

def make_resume_token(secret: bytes, uuid_bytes: bytes, session_id: bytes,
                      ttl: int = 3600) -> bytes:
    expiry = int(time.time()) + ttl
    body = struct.pack(">Q", expiry) + session_id
    mac = hmac.new(secret, uuid_bytes + body, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(body + mac)


def verify_resume_token(secret: bytes, uuid_bytes: bytes, token: bytes):
    """Return session_id if valid and unexpired, else None."""
    try:
        raw = base64.urlsafe_b64decode(token)
        body, mac = raw[:16], raw[16:32]
        expiry, session_id = struct.unpack(">Q", body[:8])[0], body[8:16]
        expect = hmac.new(secret, uuid_bytes + body, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expect):
            return None
        if expiry < time.time():
            return None
        return session_id
    except Exception:
        return None


# --------------------------------------------------------------------------
# Per-stream send window (flow control, borrowed from HTTP/2 / smux).
# --------------------------------------------------------------------------

class SendWindow:
    def __init__(self, initial: int = INITIAL_WINDOW):
        self.available = initial
        self._event = asyncio.Event()
        self._event.set()
        self.closed = False

    def credit(self, n: int):
        self.available += n
        if self.available > 0:
            self._event.set()

    def close(self):
        self.closed = True
        self._event.set()

    async def wait_for(self, n: int):
        """Wait until at least 1 byte of window; return how much we may send."""
        while self.available <= 0 and not self.closed:
            self._event.clear()
            await self._event.wait()
        if self.closed:
            raise ConnectionError("stream closed while waiting for window")
        return min(n, self.available)

    def consume(self, n: int):
        self.available -= n


class CreditTracker:
    """Receiver side: accumulate consumed bytes, emit WINDOW frames in chunks."""

    def __init__(self):
        self.pending = 0

    def consumed(self, n: int) -> int:
        """Return credit amount to send now (0 = not yet)."""
        self.pending += n
        if self.pending >= WINDOW_CREDIT_AT:
            amt, self.pending = self.pending, 0
            return amt
        return 0

    def flush(self) -> int:
        amt, self.pending = self.pending, 0
        return amt
