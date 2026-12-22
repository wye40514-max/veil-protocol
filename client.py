#!/usr/bin/env python3
"""VEIL/2 client prototype: local SOCKS5 entrance -> one multiplexed
TLS connection to the VEIL server.

- SOCKS5 TCP CONNECT and UDP ASSOCIATE (no-auth, loopback use).
- Half-close propagation, PING keepalive with dead-peer detection,
  Vision-style direct mode, server-issued padding scheme, write
  coalescing, JSON config file support.
- Certificate verification: --cafile for a real CA / pinned cert.
  --insecure exists only for the self-signed prototype setup.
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


class ClientStream:
    def __init__(self, sid, net):
        self.sid, self.net = sid, net
        self.queue = asyncio.Queue()
        self.udp_queue = asyncio.Queue()
        self.window = SendWindow()
        self.credit = CreditTracker()
        self.open_event = asyncio.Event()
        self.open_error = None
        self.vision = False
        self.sniffed = False
        self.closed = False


class MuxConnection:
    def __init__(self, cfg):
        self.cfg = cfg
        self.reader = self.writer = None
        self.streams = {}
        self.next_sid = 1
        self._connect_lock = asyncio.Lock()
        self.alive = False
        self.vision_enabled = False
        self.padder = Padder(PaddingScheme(""))
        self.out = None
        self.last_pong = 0.0
        self._tasks = set()

    async def ensure_connected(self):
        if self.alive:
            return
        async with self._connect_lock:
            if self.alive:
                return
            await self._connect()

    async def _connect(self):
        cfg = self.cfg
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if cfg.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif cfg.cafile:
            ctx.load_verify_locations(cfg.cafile)
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(cfg.server_host, cfg.server_port,
                                    ssl=ctx, server_hostname=cfg.sni),
            timeout=15)
        token = cfg.resume_token or b""
        flags = FLAG_VISION if cfg.vision else 0
        hello = (bytes([VERSION]) + cfg.uuid_bytes
                 + bytes([len(token)]) + token + bytes([flags]))
        self.writer.write(pack_frame(0, F_HELLO, pad_to_bucket(hello)))
        await self.writer.drain()
        frames = FrameReader(lambda: self.reader.read(READ_SIZE))
        sid, ftype, payload = await asyncio.wait_for(
            frames.next_frame(), timeout=15)
        if ftype != F_AUTH_OK:
            raise ConnectionError("server rejected HELLO (bad UUID/version?)")
        session_id = payload[:8]
        tlen = payload[8]
        cfg.resume_token = bytes(payload[9:9 + tlen])
        rest = payload[9 + tlen:]
        server_flags = rest[0] if rest else 0
        scheme_len = rest[1] if len(rest) > 1 else 0
        scheme_spec = bytes(rest[2:2 + scheme_len]).decode() if scheme_len else ""
        self.vision_enabled = bool(server_flags & FLAG_VISION)
        # Server-issued scheme wins; fall back to local preset if none.
        self.padder = Padder(PaddingScheme(
            scheme_spec or PRESET_SCHEMES[cfg.padding]))
        if cfg.resume_file:
            with open(cfg.resume_file, "wb") as f:
                f.write(cfg.resume_token)
        print(f"connected, session={session_id.hex()} "
              f"vision={self.vision_enabled} scheme={scheme_spec!r}")
        self.out = CoalescingWriter(
            self.writer.write,
            lambda: self.writer.transport.get_write_buffer_size(),
            self.writer.drain)
        self.alive = True
        self.last_pong = time.monotonic()
        self._spawn(self._read_loop(frames))
        self._spawn(self._keepalive())

    def _spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    async def _keepalive(self):
        """PING periodically; declare the peer dead if PONGs stop.

        This is what reaps half-open connections (NAT timeout, crashed
        server) instead of hanging streams forever.
        """
        interval = self.cfg.ping_interval
        try:
            while self.alive:
                await asyncio.sleep(interval)
                if time.monotonic() - self.last_pong > interval * 3:
                    print("keepalive: no PONG, dropping mux connection")
                    self.writer.close()
                    return
                self.send_frame(0, F_PING, struct.pack(">Q", int(time.time())))
        except asyncio.CancelledError:
            pass

    async def _read_loop(self, frames):
        try:
            while True:
                sid, ftype, payload = await frames.next_frame()
                st = self.streams.get(sid)
                if ftype == F_OPEN_OK and st:
                    st.open_event.set()
                elif ftype == F_OPEN_FAIL and st:
                    st.open_error = bytes(payload).decode(errors="replace")
                    st.open_event.set()
                elif ftype == F_DATA and st:
                    st.queue.put_nowait(payload)
                elif ftype == F_UDP_DATA and st:
                    st.udp_queue.put_nowait(payload)
                elif ftype == F_WINDOW and st and len(payload) >= 4:
                    st.window.credit(struct.unpack(">I", payload[:4])[0])
                elif ftype == F_VISION and st:
                    st.vision = True
                    st.credit.threshold = WINDOW_CREDIT_AT * 2
                elif ftype == F_CLOSE and st:
                    st.queue.put_nowait(None)
                elif ftype == F_PONG:
                    self.last_pong = time.monotonic()
                elif ftype == F_PING:
                    self.send_frame(0, F_PONG, payload)
                elif ftype == F_PADDING:
                    pass
                else:
                    raise ValueError(f"unexpected frame type {ftype:#x}")
        except Exception as e:
            print(f"mux connection lost: {e}")
        finally:
            self.alive = False
            for st in self.streams.values():
                st.queue.put_nowait(None)
                st.window.close()
                st.open_event.set()
            self.streams.clear()
            for t in list(self._tasks):
                if t is not asyncio.current_task():
                    t.cancel()

    def send_frame(self, sid, ftype, payload=b"", exempt_pad=False):
        self.out.send(self.padder.wrap(pack_frame(sid, ftype, payload),
                                       exempt=exempt_pad))

    async def open_stream(self, net, host, port) -> ClientStream:
        await self.ensure_connected()
        sid = self.next_sid
        self.next_sid += 2
        st = ClientStream(sid, net)
        self.streams[sid] = st
        self.send_frame(sid, F_OPEN, bytes([net]) + encode_addr(host, port))
        await asyncio.wait_for(st.open_event.wait(), timeout=15)
        if st.open_error is not None or not self.alive:
            self.streams.pop(sid, None)
            raise ConnectionError(st.open_error or "connection lost on open")
        return st

    async def send_data(self, st: ClientStream, data: bytes):
        if not st.sniffed:
            st.sniffed = True
            if self.vision_enabled and sniff_inner_tls(data):
                st.vision = True
                st.credit.threshold = WINDOW_CREDIT_AT * 2
                print(f"stream {st.sid}: inner TLS detected -> vision direct mode")
                self.send_frame(st.sid, F_VISION)
        chunk_size = VISION_CHUNK if st.vision else DATA_CHUNK
        view = memoryview(data)
        while view:
            allowed = await st.window.wait_for(min(len(view), chunk_size))
            chunk = bytes(view[:allowed])
            st.window.consume(len(chunk))
            self.send_frame(st.sid, F_DATA, chunk, exempt_pad=st.vision)
            view = view[allowed:]
        await self.out.drain_if_needed()

    def half_close_stream(self, st: ClientStream):
        """Local side EOF: tell server, keep receiving the reply."""
        if self.alive and not st.closed:
            try:
                self.send_frame(st.sid, F_CLOSE)
            except Exception:
                pass

    def close_stream(self, st: ClientStream):
        self.streams.pop(st.sid, None)
        st.closed = True
        st.window.close()


async def socks_reply(writer, rep=0):
    writer.write(bytes([5, rep, 0, 1, 0, 0, 0, 0, 0, 0]))
    await writer.drain()


async def handle_socks(reader, writer, mux: MuxConnection):
    try:
        ver, nmethods = await reader.readexactly(2)
        await reader.readexactly(nmethods)
        writer.write(b"\x05\x00")
        await writer.drain()
        ver, cmd, rsv, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = ".".join(str(b) for b in await reader.readexactly(4))
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(ln)).decode("idna")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6,
                                    await reader.readexactly(16))
        else:
            await socks_reply(writer, 8)
            return
        port = struct.unpack(">H", await reader.readexactly(2))[0]
        if cmd == 1:
            await relay_tcp(reader, writer, mux, host, port)
        elif cmd == 3:
            await relay_udp(reader, writer, mux)
        else:
            await socks_reply(writer, 7)
    except Exception as e:
        print(f"socks session ended: {type(e).__name__}: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def relay_tcp(reader, writer, mux, host, port):
    try:
        st = await mux.open_stream(NET_TCP, host, port)
    except Exception as e:
        print(f"open {host}:{port} failed: {e}")
        await socks_reply(writer, 5)
        return
    await socks_reply(writer, 0)

    async def local_to_mux():
        try:
            while True:
                data = await reader.read(READ_SIZE)
                if not data:
                    break
                await mux.send_data(st, data)
        except Exception:
            pass
        finally:
            mux.half_close_stream(st)

    async def mux_to_local():
        try:
            while True:
                chunk = await st.queue.get()
                if chunk is None:
                    break
                parts = [chunk]
                total = len(chunk)
                eof = False
                while total < READ_SIZE:
                    try:
                        nxt = st.queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if nxt is None:
                        eof = True
                        break
                    parts.append(nxt)
                    total += len(nxt)
                writer.writelines(parts)
                if writer.transport.get_write_buffer_size() > (4 << 20):
                    await writer.drain()
                amt = st.credit.consumed(total)
                if amt and mux.alive:
                    mux.send_frame(st.sid, F_WINDOW, struct.pack(">I", amt))
                if eof:
                    break
        except Exception:
            pass
        finally:
            mux.close_stream(st)
            try:
                writer.close()
            except Exception:
                pass

    await asyncio.gather(local_to_mux(), mux_to_local())


async def relay_udp(reader, writer, mux):
    loop = asyncio.get_running_loop()
    st = await mux.open_stream(NET_UDP, "0.0.0.0", 0)
    client_addr = {}

    class UDPIn(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            client_addr["addr"] = addr
            if len(data) < 4 or data[2] != 0:
                return
            try:
                host, port, off = decode_addr(data, 3)
            except Exception:
                return
            payload = encode_addr(host, port) + data[off:]
            mux.send_frame(st.sid, F_UDP_DATA, payload)

    transport, _ = await loop.create_datagram_endpoint(
        UDPIn, local_addr=("127.0.0.1", 0))
    bind_port = transport.get_extra_info("sockname")[1]
    writer.write(bytes([5, 0, 0, 1, 127, 0, 0, 1])
                 + struct.pack(">H", bind_port))
    await writer.drain()

    async def mux_to_client():
        while True:
            payload = await st.udp_queue.get()
            if payload is None:
                return
            host, port, off = decode_addr(payload)
            packet = b"\x00\x00\x00" + encode_addr(host, port) + bytes(payload[off:])
            if "addr" in client_addr:
                transport.sendto(packet, client_addr["addr"])

    task = asyncio.ensure_future(mux_to_client())
    try:
        await reader.read()
    except Exception:
        pass
    finally:
        task.cancel()
        transport.close()
        mux.half_close_stream(st)
        mux.close_stream(st)


class Cfg:
    pass


async def main_async(cfg):
    mux = MuxConnection(cfg)
    server = await asyncio.start_server(
        lambda r, w: handle_socks(r, w, mux), cfg.socks_host, cfg.socks_port)
    print(f"VEIL/2 client SOCKS5 on {cfg.socks_host}:{cfg.socks_port} "
          f"-> {cfg.server_host}:{cfg.server_port} sni={cfg.sni}")
    async with server:
        await server.serve_forever()


def build_cfg(args):
    file_cfg = load_config(args.config)
    cfg = Cfg()
    socks = pick(args.socks, file_cfg, "socks", "127.0.0.1:11080")
    cfg.socks_host, _, p = socks.rpartition(":")
    cfg.socks_port = int(p)
    server = pick(args.server, file_cfg, "server", None)
    if not server:
        raise SystemExit("--server required (CLI or config)")
    cfg.server_host, _, p = server.rpartition(":")
    cfg.server_port = int(p)
    uuid_str = pick(args.uuid, file_cfg, "uuid", None)
    if not uuid_str:
        raise SystemExit("--uuid required (CLI or config)")
    cfg.uuid_bytes = uuid_mod.UUID(uuid_str).bytes
    cfg.sni = pick(args.sni, file_cfg, "sni", "www.microsoft.com")
    cfg.cafile = pick(args.cafile, file_cfg, "cafile", None)
    cfg.insecure = pick(args.insecure, file_cfg, "insecure", False)
    cfg.padding = pick(args.padding, file_cfg, "padding", 1)
    cfg.vision = pick(args.vision, file_cfg, "vision", True)
    cfg.ping_interval = pick(args.ping_interval, file_cfg, "ping_interval", 25)
    cfg.resume_file = pick(args.resume_file, file_cfg, "resume_file", None)
    cfg.resume_token = b""
    if cfg.resume_file and os.path.exists(cfg.resume_file):
        cfg.resume_token = open(cfg.resume_file, "rb").read().strip()
    return cfg


def main():
    ap = argparse.ArgumentParser(description="VEIL/2 client prototype")
    ap.add_argument("--config", default=None, help="JSON config file")
    ap.add_argument("--socks", default=None)
    ap.add_argument("--server", default=None, help="host:port")
    ap.add_argument("--uuid", default=None)
    ap.add_argument("--sni", default=None)
    ap.add_argument("--cafile", default=None)
    ap.add_argument("--insecure", action="store_true", default=None)
    ap.add_argument("--padding", type=int, default=None, choices=[0, 1, 2],
                    help="fallback preset if server issues no scheme")
    ap.add_argument("--vision", action=argparse.BooleanOptionalAction,
                    default=None)
    ap.add_argument("--ping-interval", type=int, default=None,
                    help="keepalive PING interval seconds")
    ap.add_argument("--resume-file", default=None)
    args = ap.parse_args()
    asyncio.run(main_async(build_cfg(args)))


if __name__ == "__main__":
    main()
