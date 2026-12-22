#!/usr/bin/env python3
"""VEIL/2 server prototype.

- TLS listener with SNI peek: wrong-SNI connections are raw-spliced to a
  real fallback site (Reality-style fallback, simplified).
- Inside TLS: UUID auth (multi-user, per-user rate limits), multiplexed
  streams with per-stream flow control and half-close, TCP + UDP (v4+v6)
  relay, AnyTLS-style padding scheme, Vision-style direct mode for inner
  TLS, resumption tokens, connection/stream/idle limits, PING keepalive.
- Bad UUID / wrong version inside TLS gets a decoy HTTP response.

Prototype only. Not audited. See README.md.
"""
import argparse
import asyncio
import os
import socket
import ssl
import struct
import sys
import time
import uuid as uuid_mod

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa: F401,F403

DECOY_HTTP = (
    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
    b"Content-Length: 46\r\nConnection: close\r\n\r\n"
    b"<html><head><title>Welcome</title></head></html>"
)


def parse_sni(record: bytes):
    """Extract SNI host_name from a TLS ClientHello record, or None."""
    try:
        if len(record) < 5 or record[0] != 22:
            return None
        p = 5
        if record[p] != 1:
            return None
        p += 4
        p += 2 + 32
        p += 1 + record[p]
        cs_len = struct.unpack(">H", record[p:p + 2])[0]
        p += 2 + cs_len
        p += 1 + record[p]
        ext_len = struct.unpack(">H", record[p:p + 2])[0]
        p += 2
        end = min(p + ext_len, len(record))
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", record[p:p + 4])
            p += 4
            if etype == 0:
                q = p + 2
                if record[q] == 0:
                    nlen = struct.unpack(">H", record[q + 1:q + 3])[0]
                    return record[q + 3:q + 3 + nlen].decode("idna")
                return None
            p += elen
    except Exception:
        return None
    return None


class TLSStream:
    """TLS over MemoryBIO: peek SNI before terminating, batch writes.

    VEIL/2: writes are synchronous into the BIO + transport (no drain per
    frame; the CoalescingWriter decides when to drain), reads return
    whatever one decrypt produced for the FrameReader to parse in bulk.
    """

    def __init__(self, reader, writer, ctx, initial: bytes):
        self.reader, self.writer = reader, writer
        self.in_bio, self.out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.in_bio.write(initial)
        self._pending_plain = bytearray()  # plaintext blocked on WantRead

    def _flush_out(self):
        data = self.out_bio.read()
        if data:
            self.writer.write(data)

    async def _pump_in(self):
        chunk = await self.reader.read(READ_SIZE)
        if not chunk:
            raise ConnectionError("eof during TLS")
        self.in_bio.write(chunk)

    async def handshake(self):
        while True:
            try:
                self.obj.do_handshake()
                self._flush_out()
                return
            except ssl.SSLWantReadError:
                self._flush_out()
                await self._pump_in()
            except ssl.SSLWantWriteError:
                self._flush_out()

    async def read_chunk(self) -> bytes:
        """One decrypted chunk, or b'' on clean EOF."""
        while True:
            try:
                return self.obj.read(READ_SIZE)
            except ssl.SSLWantReadError:
                # Flush any plaintext that was blocked, then wait for input.
                if self._pending_plain:
                    self._try_write_pending()
                chunk = await self.reader.read(READ_SIZE)
                if not chunk:
                    return b""
                self.in_bio.write(chunk)
            except (ssl.SSLZeroReturnError, ssl.SSLError):
                return b""

    def _try_write_pending(self):
        view = memoryview(bytes(self._pending_plain))
        sent_total = 0
        try:
            while view:
                sent = self.obj.write(view)
                sent_total += sent
                view = view[sent:]
        except ssl.SSLWantReadError:
            pass
        del self._pending_plain[:sent_total]
        self._flush_out()

    def write_sync(self, data: bytes):
        if self._pending_plain:
            self._pending_plain += data
            self._try_write_pending()
            return
        view = memoryview(data)
        try:
            while view:
                sent = self.obj.write(view)
                view = view[sent:]
        except ssl.SSLWantReadError:
            # Rare post-handshake (key update etc.): queue and retry on
            # next inbound data; ordering is preserved.
            self._pending_plain += bytes(view)
        self._flush_out()

    def buffer_size(self) -> int:
        t = self.writer.transport
        return t.get_write_buffer_size() if t else 0

    async def drain(self):
        await self.writer.drain()

    def close(self):
        try:
            self.writer.close()
        except Exception:
            pass


class Stream:
    def __init__(self, sid, net):
        self.sid, self.net = sid, net
        self.window = SendWindow()
        self.credit = CreditTracker()
        self.writer = None
        self.udp_transports = {}   # family -> transport
        self.udp_cache = {}        # (host, port) -> sockaddr
        self.vision = False
        self.sniffed = False       # first DATA chunk examined for inner TLS
        self.peer_closed = False   # client half-closed its sending side
        self.done = False
        self.last_activity = time.monotonic()


class Session:
    def __init__(self, tls: TLSStream, cfg, user, vision_enabled):
        self.tls, self.cfg, self.user = tls, cfg, user
        self.vision_enabled = vision_enabled
        self.streams = {}
        self.tasks = set()
        self.last_activity = time.monotonic()
        rate = user.get("rate_kbps") or cfg.rate_kbps
        self.bucket_out = TokenBucket(rate * 1024 if rate else 0)
        self.bucket_in = TokenBucket(rate * 1024 if rate else 0)
        self.padder = Padder(cfg.scheme)
        self.out = CoalescingWriter(tls.write_sync, tls.buffer_size, tls.drain)
        self.frames = FrameReader(tls.read_chunk)

    def send_frame(self, sid, ftype, payload=b"", exempt_pad=False):
        self.out.send(self.padder.wrap(pack_frame(sid, ftype, payload),
                                       exempt=exempt_pad))

    async def run(self):
        watchdog = asyncio.ensure_future(self._watchdog())
        try:
            while True:
                sid, ftype, payload = await self.frames.next_frame()
                self.last_activity = time.monotonic()
                if ftype == F_OPEN:
                    if sid == 0 or sid % 2 == 0:
                        raise ValueError("bad stream id on OPEN")
                    if len(self.streams) >= self.cfg.max_streams:
                        self.send_frame(sid, F_OPEN_FAIL, b"too many streams")
                        continue
                    self._spawn(self.handle_open(sid, payload))
                elif ftype == F_DATA:
                    st = self.streams.get(sid)
                    if st and st.writer and not st.peer_closed:
                        st.last_activity = self.last_activity
                        await self.bucket_in.acquire(len(payload))
                        self._maybe_vision(st, payload)
                        st.writer.write(payload)
                        if st.writer.transport.get_write_buffer_size() > (4 << 20):
                            await st.writer.drain()
                        amt = st.credit.consumed(len(payload))
                        if amt:
                            self.send_frame(sid, F_WINDOW, struct.pack(">I", amt))
                elif ftype == F_UDP_DATA:
                    st = self.streams.get(sid)
                    if st and st.udp_transports:
                        await self._udp_send(st, payload)
                elif ftype == F_WINDOW:
                    st = self.streams.get(sid)
                    if st and len(payload) >= 4:
                        st.window.credit(struct.unpack(">I", payload[:4])[0])
                elif ftype == F_CLOSE:
                    self.half_close_stream(sid)
                elif ftype == F_VISION:
                    st = self.streams.get(sid)
                    if st:
                        st.vision = True
                elif ftype == F_PING:
                    self.send_frame(0, F_PONG, payload)
                elif ftype in (F_PADDING, F_PONG):
                    pass
                else:
                    raise ValueError(f"unexpected frame type {ftype:#x} from client")
        except (ConnectionError, asyncio.IncompleteReadError, ValueError) as e:
            print(f"session {self.user['name']} ended: {e}")
        finally:
            watchdog.cancel()
            for sid in list(self.streams):
                self.destroy_stream(sid)
            for t in self.tasks:
                t.cancel()
            self.out.flush()

    async def _watchdog(self):
        """Idle session/stream cleanup (half-open reaping)."""
        try:
            while True:
                await asyncio.sleep(15)
                now = time.monotonic()
                if now - self.last_activity > self.cfg.idle_timeout:
                    print(f"session {self.user['name']} idle timeout")
                    self.tls.close()
                    return
                for sid, st in list(self.streams.items()):
                    if now - st.last_activity > self.cfg.stream_timeout:
                        self.send_frame(sid, F_CLOSE)
                        self.destroy_stream(sid)
        except asyncio.CancelledError:
            pass

    def _maybe_vision(self, st: Stream, payload: bytes):
        if st.sniffed:
            return
        st.sniffed = True
        if self.vision_enabled and not st.vision and sniff_inner_tls(payload):
            st.vision = True
            st.credit.threshold = WINDOW_CREDIT_AT * 2
            print(f"stream {st.sid}: inner TLS detected -> vision direct mode")
            self.send_frame(st.sid, F_VISION)

    def _spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    def half_close_stream(self, sid):
        """Client will send no more; propagate EOF, keep replying."""
        st = self.streams.get(sid)
        if not st:
            return
        st.peer_closed = True
        if st.net == NET_UDP:
            self.destroy_stream(sid)
        elif st.writer:
            try:
                st.writer.write_eof()
            except Exception:
                pass

    def destroy_stream(self, sid):
        st = self.streams.pop(sid, None)
        if not st:
            return
        st.done = True
        st.window.close()
        if st.writer:
            try:
                st.writer.close()
            except Exception:
                pass
        for t in st.udp_transports.values():
            t.close()

    async def handle_open(self, sid, payload):
        try:
            net = payload[0]
            host, port, _ = decode_addr(payload, 1)
        except Exception:
            self.send_frame(sid, F_OPEN_FAIL, b"bad open")
            return
        st = Stream(sid, net)
        self.streams[sid] = st
        if net == NET_TCP:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=10)
            except Exception as e:
                self.streams.pop(sid, None)
                self.send_frame(sid, F_OPEN_FAIL, str(e).encode()[:200])
                return
            st.writer = writer
            self.send_frame(sid, F_OPEN_OK)
            self._spawn(self.pump_tcp_to_client(st, reader))
        elif net == NET_UDP:
            ok = await self._open_udp(st, sid)
            if not ok:
                self.streams.pop(sid, None)
                self.send_frame(sid, F_OPEN_FAIL, b"udp unavailable")
                return
            self.send_frame(sid, F_OPEN_OK)
        else:
            self.streams.pop(sid, None)
            self.send_frame(sid, F_OPEN_FAIL, b"bad net")

    async def _open_udp(self, st: Stream, sid) -> bool:
        """One datagram endpoint per family; either may be unavailable."""
        loop = asyncio.get_running_loop()
        session = self

        def make_proto():
            class UDPProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    payload = encode_addr(addr[0], addr[1]) + data
                    session.send_frame(sid, F_UDP_DATA, payload)
            return UDPProto()

        for family, local in ((socket.AF_INET, ("0.0.0.0", 0)),
                              (socket.AF_INET6, ("::", 0))):
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    make_proto, local_addr=local, family=family)
                st.udp_transports[family] = transport
            except Exception:
                pass  # family unavailable (or sandbox forbids UDP)
        return bool(st.udp_transports)

    async def _udp_send(self, st: Stream, payload: bytes):
        try:
            host, port, off = decode_addr(payload)
        except Exception:
            return
        key = (host, port)
        sockaddr = st.udp_cache.get(key)
        if sockaddr is None:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(
                    host, port, type=socket.SOCK_DGRAM)
            except Exception:
                return
            if not infos:
                return
            sockaddr = infos[0][4]
            st.udp_cache[key] = sockaddr
        family = socket.AF_INET6 if ":" in sockaddr[0] else socket.AF_INET
        transport = st.udp_transports.get(family)
        if transport:
            try:
                transport.sendto(payload[off:], sockaddr)
            except Exception:
                pass

    async def pump_tcp_to_client(self, st: Stream, reader):
        try:
            while True:
                data = await reader.read(READ_SIZE)
                if not data:
                    break
                st.last_activity = time.monotonic()
                self._maybe_vision(st, data)
                chunk_size = VISION_CHUNK if st.vision else DATA_CHUNK
                view = memoryview(data)
                while view:
                    allowed = await st.window.wait_for(
                        min(len(view), chunk_size))
                    chunk = bytes(view[:allowed])
                    st.window.consume(len(chunk))
                    await self.bucket_out.acquire(len(chunk))
                    self.send_frame(st.sid, F_DATA, chunk,
                                    exempt_pad=st.vision)
                    view = view[allowed:]
                await self.out.drain_if_needed()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            if not st.done:
                self.send_frame(st.sid, F_CLOSE)
                self.out.flush()
            self.destroy_stream(st.sid)


async def splice(reader, writer, initial: bytes, fallback):
    try:
        fr, fw = await asyncio.wait_for(
            asyncio.open_connection(fallback[0], fallback[1]), timeout=10)
    except Exception:
        writer.close()
        return
    fw.write(initial)
    await fw.drain()

    async def copy(r, w):
        try:
            while True:
                data = await r.read(READ_SIZE)
                if not data:
                    break
                w.write(data)
                if w.transport.get_write_buffer_size() > (4 << 20):
                    await w.drain()
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass
    await asyncio.gather(copy(reader, fw), copy(fr, writer))


class ConnLimiter:
    def __init__(self, max_total, max_per_ip):
        self.max_total, self.max_per_ip = max_total, max_per_ip
        self.total = 0
        self.per_ip = {}

    def acquire(self, ip) -> bool:
        if self.total >= self.max_total:
            return False
        if self.per_ip.get(ip, 0) >= self.max_per_ip:
            return False
        self.total += 1
        self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
        return True

    def release(self, ip):
        self.total -= 1
        n = self.per_ip.get(ip, 1) - 1
        if n <= 0:
            self.per_ip.pop(ip, None)
        else:
            self.per_ip[ip] = n


async def handle_client(reader, writer, cfg):
    peer = writer.get_extra_info("peername")
    ip = peer[0] if peer else "?"
    if not cfg.limiter.acquire(ip):
        print(f"[{peer}] connection limit reached, dropping")
        writer.close()
        return
    try:
        header = await asyncio.wait_for(reader.readexactly(5), timeout=10)
        rec_len = struct.unpack(">H", header[3:5])[0]
        if rec_len > 16384 + 2048:
            writer.close()
            return
        body = await asyncio.wait_for(reader.readexactly(rec_len), timeout=10)
        initial = header + body
        sni = parse_sni(initial)
        if cfg.sni and sni != cfg.sni:
            print(f"[{peer}] SNI={sni!r} != camouflage -> fallback splice")
            await splice(reader, writer, initial, cfg.fallback)
            return

        tls = TLSStream(reader, writer, cfg.ssl_ctx, initial)
        await asyncio.wait_for(tls.handshake(), timeout=10)

        frames = FrameReader(tls.read_chunk)
        sid, ftype, payload = await asyncio.wait_for(
            frames.next_frame(), timeout=10)
        auth = authenticate(payload, cfg) if ftype == F_HELLO and sid == 0 \
            else None
        if auth is None:
            print(f"[{peer}] auth failed -> decoy HTTP")
            tls.write_sync(DECOY_HTTP)
            await asyncio.sleep(0.2)
            tls.close()
            return
        user, uuid_bytes, session_id, resumed, client_flags = auth

        token = make_resume_token(cfg.secret, uuid_bytes, session_id)
        vision_enabled = bool(cfg.vision and (client_flags & FLAG_VISION))
        flags = FLAG_VISION if vision_enabled else 0
        scheme = cfg.scheme.to_spec().encode()
        auth_payload = (session_id + bytes([len(token)]) + token
                        + bytes([flags, len(scheme)]) + scheme)
        tls.write_sync(pack_frame(0, F_AUTH_OK, pad_to_bucket(auth_payload)))
        print(f"[{peer}] auth ok user={user['name']} "
              f"session={session_id.hex()} resumed={resumed} "
              f"vision={vision_enabled}")
        session = Session(tls, cfg, user, vision_enabled)
        session.frames = frames  # keep any already-buffered frames
        await session.run()
    except Exception as e:
        print(f"[{peer}] closed: {type(e).__name__}: {e}")
    finally:
        cfg.limiter.release(ip)
        try:
            writer.close()
        except Exception:
            pass


def authenticate(payload: bytes, cfg):
    """HELLO: version | uuid 16B | token_len | token | flags | padding.
    Returns (user, uuid_bytes, session_id, resumed, flags) or None."""
    try:
        if payload[0] != VERSION:
            return None
        uuid_bytes = bytes(payload[1:17])
        user = cfg.users.get(uuid_bytes)
        if user is None:
            return None
        tlen = payload[17]
        token = bytes(payload[18:18 + tlen])
        flags = payload[18 + tlen] if len(payload) > 18 + tlen else 0
        if token:
            session_id = verify_resume_token(cfg.secret, uuid_bytes, token)
            if session_id:
                return user, uuid_bytes, session_id, True, flags
        return user, uuid_bytes, os.urandom(8), False, flags
    except Exception:
        return None


class Cfg:
    pass


async def main_async(cfg):
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, cfg), cfg.listen, cfg.port)
    print(f"VEIL/2 server on {cfg.listen}:{cfg.port} sni={cfg.sni} "
          f"fallback={cfg.fallback[0]}:{cfg.fallback[1]} "
          f"users={len(cfg.users)} scheme={cfg.scheme.to_spec()!r} "
          f"vision={cfg.vision}")
    async with server:
        await server.serve_forever()


def build_cfg(args):
    file_cfg = load_config(args.config)
    cfg = Cfg()
    cfg.listen = pick(args.listen, file_cfg, "listen", "0.0.0.0")
    cfg.port = pick(args.port, file_cfg, "port", 8443)
    cfg.sni = pick(args.sni, file_cfg, "sni", "www.microsoft.com")
    fallback = pick(args.fallback, file_cfg, "fallback", "www.microsoft.com:443")
    host, _, port = fallback.rpartition(":")
    cfg.fallback = (host, int(port))
    cfg.vision = pick(args.vision, file_cfg, "vision", True)
    cfg.rate_kbps = pick(args.rate_limit_kbps, file_cfg, "rate_limit_kbps", 0)
    cfg.max_streams = pick(args.max_streams, file_cfg, "max_streams", 256)
    cfg.idle_timeout = pick(args.idle_timeout, file_cfg, "idle_timeout", 180)
    cfg.stream_timeout = pick(args.stream_timeout, file_cfg,
                              "stream_timeout", 600)
    max_conn = pick(args.max_connections, file_cfg, "max_connections", 256)
    max_per_ip = pick(args.max_per_ip, file_cfg, "max_per_ip", 32)
    cfg.limiter = ConnLimiter(max_conn, max_per_ip)

    scheme_spec = pick(args.padding_scheme, file_cfg, "padding_scheme", None)
    if scheme_spec is None:
        level = pick(args.padding, file_cfg, "padding", 1)
        scheme_spec = PRESET_SCHEMES[level]
    cfg.scheme = PaddingScheme(scheme_spec)

    cfg.users = {}
    for u in file_cfg.get("users", []):
        cfg.users[uuid_mod.UUID(u["uuid"]).bytes] = {
            "name": u.get("name", "user"),
            "rate_kbps": u.get("rate_kbps", 0),
        }
    for i, u in enumerate(args.uuid or []):
        cfg.users[uuid_mod.UUID(u).bytes] = {"name": f"cli-{i}",
                                             "rate_kbps": 0}
    for u in file_cfg.get("uuids", []):
        cfg.users.setdefault(uuid_mod.UUID(u).bytes,
                             {"name": "user", "rate_kbps": 0})
    if not cfg.users:
        raise SystemExit("no users configured: pass --uuid or config users")

    secret = pick(args.secret, file_cfg, "secret", None)
    cfg.secret = secret.encode() if secret else os.urandom(32)
    cert = pick(args.cert, file_cfg, "cert", None)
    key = pick(args.key, file_cfg, "key", None)
    if not cert or not key:
        raise SystemExit("--cert and --key required (CLI or config)")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    cfg.ssl_ctx = ctx
    return cfg


def main():
    ap = argparse.ArgumentParser(description="VEIL/2 server prototype")
    ap.add_argument("--config", default=None, help="JSON config file")
    ap.add_argument("--listen", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--uuid", action="append", default=None,
                    help="allowed client UUID (repeatable)")
    ap.add_argument("--cert", default=None)
    ap.add_argument("--key", default=None)
    ap.add_argument("--sni", default=None)
    ap.add_argument("--fallback", default=None)
    ap.add_argument("--padding", type=int, default=None, choices=[0, 1, 2],
                    help="preset padding level (expands to a scheme)")
    ap.add_argument("--padding-scheme", default=None,
                    help='AnyTLS-style scheme, e.g. "stop=8,0=30-30,1=100-400"')
    ap.add_argument("--vision", action=argparse.BooleanOptionalAction,
                    default=None, help="Vision-style direct mode (default on)")
    ap.add_argument("--rate-limit-kbps", type=int, default=None,
                    help="per-session rate limit per direction, KB/s (0=off)")
    ap.add_argument("--max-connections", type=int, default=None)
    ap.add_argument("--max-per-ip", type=int, default=None)
    ap.add_argument("--max-streams", type=int, default=None,
                    help="max concurrent streams per session")
    ap.add_argument("--idle-timeout", type=int, default=None,
                    help="close session after N s without any frame")
    ap.add_argument("--stream-timeout", type=int, default=None,
                    help="close stream after N s without data")
    ap.add_argument("--secret", default=None)
    args = ap.parse_args()
    asyncio.run(main_async(build_cfg(args)))


if __name__ == "__main__":
    main()
