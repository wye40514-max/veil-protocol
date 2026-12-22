#!/usr/bin/env python3
"""VEIL/1 server prototype.

- TLS listener with SNI peek: connections whose SNI is not the configured
  camouflage name are raw-spliced to a real fallback site (Reality-style
  fallback, simplified: auth is inside TLS, not in the ClientHello).
- Inside TLS: UUID auth (VLESS-style, no protocol-layer encryption),
  multiplexed streams with per-stream flow control, TCP + UDP relay,
  padding frames, resumption tokens.
- Bad UUID inside TLS gets a decoy HTTP response, not a protocol error.

Prototype only. Not audited. See README.md.
"""
import argparse
import asyncio
import os
import ssl
import struct
import sys
import uuid as uuid_mod

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa: F401,F403

DECOY_HTTP = (
    b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
    b"Content-Length: 46\r\nConnection: close\r\n\r\n"
    b"<html><head><title>Welcome</title></head></html>"
)


# ---------------------------------------------------------------------------
# TLS ClientHello SNI peek (no decryption; SNI is plaintext by design)
# ---------------------------------------------------------------------------

def parse_sni(record: bytes):
    """Extract SNI host_name from a TLS ClientHello record, or None."""
    try:
        if len(record) < 5 or record[0] != 22:  # handshake record
            return None
        p = 5
        if record[p] != 1:  # ClientHello
            return None
        p += 4              # handshake type + length(3)
        p += 2 + 32         # version + random
        p += 1 + record[p]  # session id
        cs_len = struct.unpack(">H", record[p:p + 2])[0]
        p += 2 + cs_len     # cipher suites
        p += 1 + record[p]  # compression methods
        ext_len = struct.unpack(">H", record[p:p + 2])[0]
        p += 2
        end = min(p + ext_len, len(record))
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", record[p:p + 4])
            p += 4
            if etype == 0:  # server_name
                q = p + 2   # server_name_list length
                if record[q] == 0:  # host_name
                    nlen = struct.unpack(">H", record[q + 1:q + 3])[0]
                    return record[q + 3:q + 3 + nlen].decode("idna")
                return None
            p += elen
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# TLS over MemoryBIO so we can peek at the ClientHello before deciding
# whether to terminate TLS ourselves or splice to the fallback site.
# ---------------------------------------------------------------------------

class TLSStream:
    def __init__(self, reader, writer, ctx, initial: bytes):
        self.reader, self.writer = reader, writer
        self.in_bio, self.out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.in_bio.write(initial)
        self._wlock = asyncio.Lock()
        self._buf = bytearray()

    async def _flush(self):
        data = self.out_bio.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def _pump_in(self):
        chunk = await self.reader.read(65536)
        if not chunk:
            raise ConnectionError("eof during TLS")
        self.in_bio.write(chunk)

    async def handshake(self):
        while True:
            try:
                self.obj.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                await self._pump_in()
            except ssl.SSLWantWriteError:
                await self._flush()

    async def readexactly(self, n: int) -> bytes:
        while len(self._buf) < n:
            try:
                chunk = self.obj.read(65536)
                if not chunk:
                    raise asyncio.IncompleteReadError(bytes(self._buf), n)
                self._buf += chunk
            except ssl.SSLWantReadError:
                await self._pump_in()
            except (ssl.SSLZeroReturnError, ssl.SSLError) as e:
                raise ConnectionError(f"tls read: {e}")
        out, self._buf = bytes(self._buf[:n]), self._buf[n:]
        return out

    async def write(self, data: bytes):
        async with self._wlock:
            view = memoryview(data)
            while view:
                try:
                    sent = self.obj.write(view)
                    view = view[sent:]
                except ssl.SSLWantReadError:
                    await self._pump_in()
            await self._flush()

    def close(self):
        try:
            self.writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# One authenticated client session: multiplexed streams
# ---------------------------------------------------------------------------

class Stream:
    def __init__(self, sid, net):
        self.sid, self.net = sid, net
        self.window = SendWindow()       # our sending budget toward client
        self.credit = CreditTracker()    # credit we owe the client
        self.writer = None               # TCP target writer
        self.udp_transport = None
        self.closed = False


class Session:
    def __init__(self, tls: TLSStream, cfg):
        self.tls, self.cfg = tls, cfg
        self.streams = {}
        self.tasks = set()

    async def send_frame(self, sid, ftype, payload=b""):
        await self.tls.write(pack_frame(sid, ftype, payload))

    async def run(self):
        try:
            while True:
                sid, ftype, payload = await read_frame(self.tls.readexactly)
                if ftype == F_OPEN:
                    self._spawn(self.handle_open(sid, payload))
                elif ftype == F_DATA:
                    st = self.streams.get(sid)
                    if st and st.writer:
                        st.writer.write(payload)
                        await st.writer.drain()
                        amt = st.credit.consumed(len(payload))
                        if amt:
                            await self.send_frame(sid, F_WINDOW, struct.pack(">I", amt))
                elif ftype == F_UDP_DATA:
                    st = self.streams.get(sid)
                    if st and st.udp_transport:
                        host, port, off = decode_addr(payload)
                        st.udp_transport.sendto(payload[off:], (host, port))
                elif ftype == F_WINDOW:
                    st = self.streams.get(sid)
                    if st:
                        st.window.credit(struct.unpack(">I", payload[:4])[0])
                elif ftype == F_CLOSE:
                    self.close_stream(sid)
                elif ftype == F_PING:
                    await self.send_frame(0, F_PONG, payload)
                elif ftype == F_PADDING:
                    pass
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            for sid in list(self.streams):
                self.close_stream(sid)
            for t in self.tasks:
                t.cancel()

    def _spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)

    def close_stream(self, sid):
        st = self.streams.pop(sid, None)
        if not st:
            return
        st.closed = True
        st.window.close()
        if st.writer:
            try:
                st.writer.close()
            except Exception:
                pass
        if st.udp_transport:
            st.udp_transport.close()

    async def handle_open(self, sid, payload):
        try:
            net = payload[0]
            host, port, _ = decode_addr(payload, 1)
        except Exception:
            await self.send_frame(sid, F_OPEN_FAIL, b"bad open")
            return
        st = Stream(sid, net)
        self.streams[sid] = st
        if net == NET_TCP:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=10)
            except Exception as e:
                self.streams.pop(sid, None)
                await self.send_frame(sid, F_OPEN_FAIL, str(e).encode()[:200])
                return
            st.writer = writer
            await self.send_frame(sid, F_OPEN_OK)
            self._spawn(self.pump_tcp_to_client(st, reader))
        elif net == NET_UDP:
            loop = asyncio.get_running_loop()
            session = self

            class UDPProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    payload = encode_addr(addr[0], addr[1]) + data
                    asyncio.ensure_future(
                        session.send_frame(sid, F_UDP_DATA, payload))
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    UDPProto, local_addr=("0.0.0.0", 0))
            except Exception as e:
                self.streams.pop(sid, None)
                await self.send_frame(sid, F_OPEN_FAIL, str(e).encode()[:200])
                return
            st.udp_transport = transport
            await self.send_frame(sid, F_OPEN_OK)
        else:
            self.streams.pop(sid, None)
            await self.send_frame(sid, F_OPEN_FAIL, b"bad net")

    async def pump_tcp_to_client(self, st: Stream, reader):
        try:
            while True:
                data = await reader.read(DATA_CHUNK)
                if not data:
                    break
                view = memoryview(data)
                while view:
                    allowed = await st.window.wait_for(len(view))
                    chunk = bytes(view[:allowed])
                    st.window.consume(len(chunk))
                    await self.send_frame(st.sid, F_DATA, chunk)
                    pad = random_padding_frame(self.cfg.padding)
                    if pad:
                        await self.tls.write(pad)
                    view = view[allowed:]
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            if not st.closed:
                try:
                    await self.send_frame(st.sid, F_CLOSE)
                except Exception:
                    pass
            self.close_stream(st.sid)


# ---------------------------------------------------------------------------
# Connection entry: SNI routing -> fallback splice or TLS + auth
# ---------------------------------------------------------------------------

async def splice(reader, writer, initial: bytes, fallback):
    """Raw-relay to the real fallback site (probe sees a genuine site)."""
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
                data = await r.read(65536)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass
    await asyncio.gather(copy(reader, fw), copy(fr, writer))


async def handle_client(reader, writer, cfg):
    peer = writer.get_extra_info("peername")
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

        sid, ftype, payload = await asyncio.wait_for(
            read_frame(tls.readexactly), timeout=10)
        ok, session_id, resumed = authenticate(payload, cfg) \
            if ftype == F_HELLO and sid == 0 else (False, None, False)
        if not ok:
            print(f"[{peer}] auth failed -> decoy HTTP")
            await tls.write(DECOY_HTTP)
            await asyncio.sleep(0.2)
            tls.close()
            return

        token = make_resume_token(cfg.secret, cfg.last_uuid, session_id)
        auth_payload = session_id + bytes([len(token)]) + token
        await tls.write(pack_frame(0, F_AUTH_OK, pad_to_bucket(auth_payload)))
        print(f"[{peer}] auth ok session={session_id.hex()} resumed={resumed}")
        await Session(tls, cfg).run()
    except Exception as e:
        print(f"[{peer}] closed: {type(e).__name__}: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


def authenticate(payload: bytes, cfg):
    """HELLO payload: version u8 | uuid 16B | token_len u8 | token | padding"""
    try:
        if payload[0] != VERSION:
            return False, None, False
        uuid_bytes = payload[1:17]
        if uuid_bytes not in cfg.uuids:
            return False, None, False
        cfg.last_uuid = uuid_bytes
        tlen = payload[17]
        token = payload[18:18 + tlen]
        if token:
            session_id = verify_resume_token(cfg.secret, uuid_bytes, token)
            if session_id:
                return True, session_id, True
        return True, os.urandom(8), False
    except Exception:
        return False, None, False


class Cfg:
    pass


async def main_async(cfg):
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, cfg), cfg.listen, cfg.port)
    print(f"VEIL/1 server on {cfg.listen}:{cfg.port} sni={cfg.sni} "
          f"fallback={cfg.fallback[0]}:{cfg.fallback[1]} padding={cfg.padding}")
    async with server:
        await server.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="VEIL/1 server prototype")
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--uuid", action="append", required=True,
                    help="allowed client UUID (repeatable)")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--sni", default="www.microsoft.com",
                    help="camouflage SNI clients must present")
    ap.add_argument("--fallback", default="www.microsoft.com:443",
                    help="real site to splice wrong-SNI probes to")
    ap.add_argument("--padding", type=int, default=1, choices=[0, 1, 2])
    ap.add_argument("--secret", default=None,
                    help="resumption-token HMAC secret (default: random per boot)")
    args = ap.parse_args()

    cfg = Cfg()
    cfg.listen, cfg.port, cfg.sni, cfg.padding = \
        args.listen, args.port, args.sni, args.padding
    cfg.uuids = {uuid_mod.UUID(u).bytes for u in args.uuid}
    host, _, port = args.fallback.rpartition(":")
    cfg.fallback = (host, int(port))
    cfg.secret = (args.secret.encode() if args.secret else os.urandom(32))
    cfg.last_uuid = b""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    cfg.ssl_ctx = ctx
    asyncio.run(main_async(cfg))


if __name__ == "__main__":
    main()
