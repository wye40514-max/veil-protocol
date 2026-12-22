"""VEIL/2 common wire-format helpers.

Frame format (inside the outer TLS connection), unchanged from VEIL/1:
    +-----------+--------+-----------+------------------+
    | stream_id |  type  |  length   |     payload      |
    |   u32 BE  |  u8    |  u32 BE   |  `length` bytes  |
    +-----------+--------+-----------+------------------+
stream_id 0 is the control stream. Client-initiated data streams use odd
ids, server never initiates streams.

VEIL/2 changes vs /1 (incompatible HELLO/AUTH_OK, hence the version bump):
  - HELLO:    version u8 | uuid 16B | token_len u8 | token | flags u8
  - AUTH_OK:  session_id 8B | token_len u8 | token | flags u8
              | scheme_len u8 | padding-scheme ascii
  - flags bit0 = Vision-style direct mode capable/enabled.
  - New frame type F_VISION: sender switched this stream to direct mode
    (inner TLS detected: large frames, no padding for this stream).
  - Padding is an AnyTLS-style per-packet-index scheme issued by the
    server in AUTH_OK, replacing /1's coarse random padding levels
    (levels remain as presets that expand to schemes).
A VEIL/2 server rejects VEIL/1 HELLOs (decoy path); no mixed-version
operation. Upgrade client and server together.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import time

VERSION = 2
FLAG_VISION = 0x01

# Frame types
F_HELLO = 0x01
F_AUTH_OK = 0x02
F_OPEN = 0x03
F_OPEN_OK = 0x04
F_OPEN_FAIL = 0x05
F_DATA = 0x06
F_CLOSE = 0x07       # half-close: sender will send no more DATA on stream
F_WINDOW = 0x08
F_PING = 0x09
F_PONG = 0x0A
F_PADDING = 0x0B
F_UDP_DATA = 0x0C
F_VISION = 0x0D      # stream switched to Vision-style direct mode
KNOWN_TYPES = frozenset(range(0x01, 0x0E))

NET_TCP = 1
NET_UDP = 2

MAX_FRAME = 1 << 20            # hard cap on one frame payload
DATA_CHUNK = 64 * 1024         # normal DATA fragmentation (was 16K in /1)
VISION_CHUNK = 64 * 1024       # direct-mode DATA fragmentation
INITIAL_WINDOW = 2 * 1024 * 1024  # per-stream window (was 256K in /1)
WINDOW_CREDIT_AT = 512 * 1024  # receiver returns credit in chunks of this
READ_SIZE = 256 * 1024         # socket/TLS read size

_HDR = struct.Struct(">IBI")  # stream_id, type, length
HDR_SIZE = _HDR.size


def pack_frame(sid: int, ftype: int, payload: bytes = b"") -> bytes:
    return b"".join((_HDR.pack(sid, ftype, len(payload)), payload))


class FrameReader:
    """Buffered frame parser over an async read_chunk()->bytes callable.

    VEIL/1 did two readexactly() calls per frame (header, then payload),
    each slicing a bytearray. This parses as many whole frames as one
    socket/TLS read delivered, which is where most of the /2 speedup on
    the receive path comes from. Raises ValueError on oversized length
    or unknown frame type (caller drops the connection: a peer sending
    garbage frames is either broken or probing).
    """

    def __init__(self, read_chunk):
        self._read_chunk = read_chunk
        self._buf = bytearray()
        self._frames = []  # parsed (sid, ftype, payload) awaiting pickup
        # payloads are memoryview slices of an immutable snapshot of the
        # read chunk: no per-frame copy. Consumers must bytes() anything
        # they keep or concatenate.

    async def next_frame(self):
        while not self._frames:
            chunk = await self._read_chunk()
            if not chunk:
                raise ConnectionError("eof")
            self._buf += chunk
            self._parse()
        return self._frames.pop(0)

    def _parse(self):
        buf = bytes(self._buf)
        view = memoryview(buf)
        pos = 0
        while len(buf) - pos >= HDR_SIZE:
            sid, ftype, length = _HDR.unpack_from(buf, pos)
            if length > MAX_FRAME:
                raise ValueError(f"frame too large: {length}")
            if ftype not in KNOWN_TYPES:
                raise ValueError(f"unknown frame type: {ftype:#x}")
            if len(buf) - pos < HDR_SIZE + length:
                break
            start = pos + HDR_SIZE
            self._frames.append((sid, ftype, view[start:start + length]))
            pos = start + length
        del self._buf[:pos]


class CoalescingWriter:
    """Batch small frame writes into fewer TLS records / syscalls.

    send() is synchronous and just buffers; a flush is scheduled for the
    next loop tick, so a burst of frames produced in one tick (the common
    case when a 256K read is split into DATA frames) goes out as one
    write. Callers that need backpressure await drain_if_needed().
    write_sync(bytes) must accept the whole buffer; buffer_size() reports
    bytes queued in the transport (for drain decisions).
    """

    def __init__(self, write_sync, buffer_size, drain, high_water=4 << 20):
        self._write_sync = write_sync
        self._buffer_size = buffer_size
        self._drain = drain
        self._high_water = high_water
        self._pending = []
        self._pending_len = 0
        self._flush_scheduled = False

    def send(self, data: bytes):
        self._pending.append(data)
        self._pending_len += len(data)
        if self._pending_len >= 256 * 1024:
            self.flush()
        elif not self._flush_scheduled:
            self._flush_scheduled = True
            asyncio.get_running_loop().call_soon(self._flush_tick)

    def _flush_tick(self):
        self._flush_scheduled = False
        self.flush()

    def flush(self):
        if self._pending:
            self._write_sync(b"".join(self._pending)
                             if len(self._pending) > 1 else self._pending[0])
            self._pending.clear()
            self._pending_len = 0

    async def drain_if_needed(self):
        self.flush()
        if self._buffer_size() > self._high_water:
            await self._drain()


# --------------------------------------------------------------------------
# Address codec:  atyp u8 | addr | port u16 BE (SOCKS5/VLESS encoding)
# --------------------------------------------------------------------------

def encode_addr(host: str, port: int) -> bytes:
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack(">H", port)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) \
            + struct.pack(">H", port)
    except OSError:
        pass
    h = host.encode("idna")
    if len(h) > 255:
        raise ValueError("domain too long")
    return b"\x03" + bytes([len(h)]) + h + struct.pack(">H", port)


def decode_addr(buf: bytes, off: int = 0):
    """Return (host, port, next_offset). Raises ValueError on truncation."""
    if off >= len(buf):
        raise ValueError("truncated address")
    atyp = buf[off]
    off += 1
    if atyp == 1:
        need, host = 4, None
        if off + need + 2 > len(buf):
            raise ValueError("truncated ipv4 address")
        host = socket.inet_ntoa(buf[off:off + 4])
        off += 4
    elif atyp == 4:
        if off + 16 + 2 > len(buf):
            raise ValueError("truncated ipv6 address")
        host = socket.inet_ntop(socket.AF_INET6, buf[off:off + 16])
        off += 16
    elif atyp == 3:
        if off >= len(buf):
            raise ValueError("truncated domain address")
        ln = buf[off]
        off += 1
        if off + ln + 2 > len(buf):
            raise ValueError("truncated domain address")
        host = bytes(buf[off:off + ln]).decode("idna")
        off += ln
    else:
        raise ValueError(f"bad atyp {atyp}")
    port = struct.unpack(">H", buf[off:off + 2])[0]
    return host, port, off + 2


# --------------------------------------------------------------------------
# Padding scheme (AnyTLS-style): "stop=8,0=30-30,1=100-400,2=400-500"
# Packet indices count frames sent on the connection (0-based). For index
# i with a rule lo-hi, a PADDING frame is appended so frame+padding total
# lands in [lo, hi] (random within the range); already-larger frames are
# left alone. After `stop` packets no padding is added. The server issues
# the scheme in AUTH_OK; both directions use it. Vision-mode DATA frames
# are exempt (that is the point of direct mode).
# --------------------------------------------------------------------------

PRESET_SCHEMES = {
    0: "",
    1: "stop=8,0=30-30,1=100-400,2=400-500,3=400-500,4=500-1000,"
       "5=500-1000,6=500-1000,7=500-1000",
    2: "stop=16,0=30-30,1=100-400,2=400-500,3=400-500,4=500-1000,"
       "5=500-1000,6=500-1000,7=500-1000,8=1000-2000,9=1000-2000,"
       "10=1000-2000,11=1000-2000,12=1000-2000,13=1000-2000,"
       "14=1000-2000,15=1000-2000",
}


class PaddingScheme:
    def __init__(self, spec: str = ""):
        self.stop = 0
        self.rules = {}  # index -> (lo, hi)
        spec = (spec or "").strip()
        if not spec:
            return
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            key, _, val = part.partition("=")
            key, val = key.strip(), val.strip()
            if key == "stop":
                self.stop = int(val)
            else:
                lo, _, hi = val.partition("-")
                self.rules[int(key)] = (int(lo), int(hi) if hi else int(lo))
        if self.rules and not self.stop:
            self.stop = max(self.rules) + 1

    def __bool__(self):
        return bool(self.rules)

    def to_spec(self) -> str:
        if not self.rules:
            return ""
        parts = [f"stop={self.stop}"]
        for i in sorted(self.rules):
            lo, hi = self.rules[i]
            parts.append(f"{i}={lo}-{hi}")
        return ",".join(parts)


class Padder:
    """Stateful per-connection padding applier."""

    def __init__(self, scheme: PaddingScheme):
        self.scheme = scheme
        self.count = 0

    def wrap(self, packed: bytes, exempt: bool = False) -> bytes:
        idx = self.count
        self.count += 1
        if exempt or not self.scheme or idx >= self.scheme.stop:
            return packed
        rule = self.scheme.rules.get(idx)
        if not rule:
            return packed
        lo, hi = rule
        target = lo if hi <= lo else lo + int.from_bytes(
            os.urandom(2), "big") % (hi - lo + 1)
        pad_len = target - len(packed) - HDR_SIZE
        if pad_len <= 0:
            return packed
        return packed + pack_frame(0, F_PADDING, os.urandom(pad_len))


def pad_to_bucket(payload: bytes, lo: int = 256, hi: int = 512) -> bytes:
    target = lo + int.from_bytes(os.urandom(2), "big") % (hi - lo)
    if len(payload) >= target:
        return payload
    return payload + os.urandom(target - len(payload))


# --------------------------------------------------------------------------
# Vision-style direct mode detection.
# XTLS Vision splices inner TLS records past the outer TLS layer entirely
# (no double encryption) once it sees a TLS 1.3 handshake inside. We
# cannot do that here: the outer TLS is terminated by Python's ssl module
# and there is no raw-record splice path. What we can do is detect inner
# TLS and stop paying frame-layer costs that buy nothing against an
# already-encrypted payload: bigger DATA frames, no padding, coarser
# credit. Double encryption remains. See README for the honest gap.
# --------------------------------------------------------------------------

def sniff_inner_tls(data: bytes) -> bool:
    """True if data starts like a TLS record (handshake or app-data)."""
    return len(data) >= 3 and data[0] in (0x16, 0x17) \
        and data[1] == 0x03 and 0x01 <= data[2] <= 0x04


# --------------------------------------------------------------------------
# Resumption token (unchanged from VEIL/1)
# --------------------------------------------------------------------------

def make_resume_token(secret: bytes, uuid_bytes: bytes, session_id: bytes,
                      ttl: int = 3600) -> bytes:
    expiry = int(time.time()) + ttl
    body = struct.pack(">Q", expiry) + session_id
    mac = hmac.new(secret, uuid_bytes + body, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(body + mac)


def verify_resume_token(secret: bytes, uuid_bytes: bytes, token: bytes):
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
# Flow control + rate limiting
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
        while self.available <= 0 and not self.closed:
            self._event.clear()
            await self._event.wait()
        if self.closed:
            raise ConnectionError("stream closed while waiting for window")
        return min(n, self.available)

    def consume(self, n: int):
        self.available -= n


class CreditTracker:
    def __init__(self, threshold: int = WINDOW_CREDIT_AT):
        self.pending = 0
        self.threshold = threshold

    def consumed(self, n: int) -> int:
        self.pending += n
        if self.pending >= self.threshold:
            amt, self.pending = self.pending, 0
            return amt
        return 0


class TokenBucket:
    """Async rate limiter; rate_bytes=0 disables. Burst = 1 second."""

    def __init__(self, rate_bytes: int = 0):
        self.rate = rate_bytes
        self.tokens = float(rate_bytes)
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, n: int):
        if not self.rate:
            return
        async with self._lock:
            while True:
                now = time.monotonic()
                self.tokens = min(float(self.rate),
                                  self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= n or (self.tokens > 0 and n > self.rate):
                    self.tokens -= n
                    return
                await asyncio.sleep((n - self.tokens) / self.rate)


# --------------------------------------------------------------------------
# JSON config file support: file provides defaults, CLI overrides.
# --------------------------------------------------------------------------

def load_config(path):
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        raise ValueError("config file must contain a JSON object")
    return cfg


def pick(cli_val, file_cfg, key, default=None):
    """CLI (when not None) beats config file beats default."""
    if cli_val is not None:
        return cli_val
    return file_cfg.get(key, default)
