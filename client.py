#!/usr/bin/env python3
"""VEIL/1 client prototype: local SOCKS5 entrance -> one multiplexed
TLS connection to the VEIL server.

- SOCKS5 TCP CONNECT and UDP ASSOCIATE (no-auth, loopback use).
- All streams share one TLS connection; reconnects present the
  resumption token issued by the server.
- Certificate verification: use --cafile for a real CA / pinned cert.
  --insecure exists only for the self-signed prototype setup.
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


class ClientStream:
    def __init__(self, sid, net):
        self.sid, self.net = sid, net
        self.queue = asyncio.Queue()      # inbound DATA chunks / None = EOF
        self.udp_queue = asyncio.Queue()  # inbound UDP datagram payloads
        self.window = SendWindow()
        self.credit = CreditTracker()
        self.open_event = asyncio.Event()
        self.open_error = None
        self.closed = False


class MuxConnection:
    def __init__(self, cfg):
        self.cfg = cfg
        self.reader = self.writer = None
        self.streams = {}
        self.next_sid = 1
        self._wlock = asyncio.Lock()
        self._connect_lock = asyncio.Lock()
        self.alive = False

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
        hello = bytes([VERSION]) + cfg.uuid_bytes + bytes([len(token)]) + token
        self.writer.write(pack_frame(0, F_HELLO, pad_to_bucket(hello)))
        await self.writer.drain()
        sid, ftype, payload = await asyncio.wait_for(
            read_frame(self.reader.readexactly), timeout=15)
        if ftype != F_AUTH_OK:
            raise ConnectionError("server rejected HELLO (bad UUID?)")
        session_id = payload[:8]
        tlen = payload[8]
        cfg.resume_token = payload[9:9 + tlen]
        if cfg.resume_file:
            with open(cfg.resume_file, "wb") as f:
                f.write(cfg.resume_token)
        print(f"connected, session={session_id.hex()}")
        self.alive = True
        asyncio.ensure_future(self._read_loop())

    async def _read_loop(self):
        try:
            while True:
                sid, ftype, payload = await read_frame(self.reader.readexactly)
                st = self.streams.get(sid)
                if ftype == F_OPEN_OK and st:
                    st.open_event.set()
                elif ftype == F_OPEN_FAIL and st:
                    st.open_error = payload.decode(errors="replace")
                    st.open_event.set()
                elif ftype == F_DATA and st:
                    st.queue.put_nowait(payload)
                elif ftype == F_UDP_DATA and st:
                    st.udp_queue.put_nowait(payload)
                elif ftype == F_WINDOW and st:
                    st.window.credit(struct.unpack(">I", payload[:4])[0])
                elif ftype == F_CLOSE and st:
                    st.queue.put_nowait(None)
                elif ftype == F_PING:
                    await self.send_frame(0, F_PONG, payload)
                # F_PADDING / F_PONG: ignore
        except Exception as e:
            print(f"mux connection lost: {e}")
        finally:
            self.alive = False
            for st in self.streams.values():
                st.queue.put_nowait(None)
                st.window.close()
                st.open_event.set()
            self.streams.clear()

    async def send_frame(self, sid, ftype, payload=b""):
        async with self._wlock:
            self.writer.write(pack_frame(sid, ftype, payload))
            pad = random_padding_frame(self.cfg.padding)
            if pad:
                self.writer.write(pad)
            await self.writer.drain()

    async def open_stream(self, net, host, port) -> ClientStream:
        await self.ensure_connected()
        sid = self.next_sid
        self.next_sid += 2
        st = ClientStream(sid, net)
        self.streams[sid] = st
        await self.send_frame(sid, F_OPEN, bytes([net]) + encode_addr(host, port))
        await asyncio.wait_for(st.open_event.wait(), timeout=15)
        if st.open_error is not None or not self.alive:
            self.streams.pop(sid, None)
            raise ConnectionError(st.open_error or "connection lost on open")
        return st

    async def send_data(self, st: ClientStream, data: bytes):
        view = memoryview(data)
        while view:
            allowed = await st.window.wait_for(min(len(view), DATA_CHUNK))
            chunk = bytes(view[:allowed])
            st.window.consume(len(chunk))
            await self.send_frame(st.sid, F_DATA, chunk)
            view = view[allowed:]

    def close_stream(self, st: ClientStream):
        self.streams.pop(st.sid, None)
        st.closed = True
        st.window.close()
        if self.alive:
            asyncio.ensure_future(self._send_close(st.sid))

    async def _send_close(self, sid):
        try:
            await self.send_frame(sid, F_CLOSE)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# SOCKS5 entrance
# ---------------------------------------------------------------------------

async def socks_reply(writer, rep=0):
    writer.write(bytes([5, rep, 0, 1, 0, 0, 0, 0, 0, 0]))
    await writer.drain()


async def handle_socks(reader, writer, mux: MuxConnection):
    try:
        ver, nmethods = await reader.readexactly(2)
        await reader.readexactly(nmethods)
        writer.write(b"\x05\x00")  # no auth
        await writer.drain()
        ver, cmd, rsv, atyp = await reader.readexactly(4)
        if atyp == 1:
            host = ".".join(str(b) for b in await reader.readexactly(4))
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(ln)).decode("idna")
        elif atyp == 4:
            import socket as _s
            host = _s.inet_ntop(_s.AF_INET6, await reader.readexactly(16))
        else:
            await socks_reply(writer, 8)
            return
        port = struct.unpack(">H", await reader.readexactly(2))[0]

        if cmd == 1:      # CONNECT
            await relay_tcp(reader, writer, mux, host, port)
        elif cmd == 3:    # UDP ASSOCIATE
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
                data = await reader.read(65536)
                if not data:
                    break
                await mux.send_data(st, data)
        except Exception:
            pass
        finally:
            mux.close_stream(st)

    async def mux_to_local():
        try:
            while True:
                chunk = await st.queue.get()
                if chunk is None:
                    break
                writer.write(chunk)
                await writer.drain()
                amt = st.credit.consumed(len(chunk))
                if amt and mux.alive:
                    await mux.send_frame(st.sid, F_WINDOW, struct.pack(">I", amt))
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    await asyncio.gather(local_to_mux(), mux_to_local())


async def relay_udp(reader, writer, mux):
    """SOCKS5 UDP ASSOCIATE: one VEIL UDP stream per association."""
    loop = asyncio.get_running_loop()
    st = await mux.open_stream(NET_UDP, "0.0.0.0", 0)
    client_addr = {}

    class UDPIn(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            client_addr["addr"] = addr
            # SOCKS5 UDP header: RSV(2) FRAG(1) ATYP...
            if len(data) < 4 or data[2] != 0:
                return  # fragmentation unsupported
            try:
                host, port, off = decode_addr(data, 3)
            except Exception:
                return
            payload = encode_addr(host, port) + data[off:]
            asyncio.ensure_future(mux.send_frame(st.sid, F_UDP_DATA, payload))

    transport, _ = await loop.create_datagram_endpoint(
        UDPIn, local_addr=("127.0.0.1", 0))
    bind_port = transport.get_extra_info("sockname")[1]
    writer.write(bytes([5, 0, 0, 1, 127, 0, 0, 1]) + struct.pack(">H", bind_port))
    await writer.drain()

    async def mux_to_client():
        while True:
            payload = await st.udp_queue.get()
            host, port, off = decode_addr(payload)
            packet = b"\x00\x00\x00" + encode_addr(host, port) + payload[off:]
            if "addr" in client_addr:
                transport.sendto(packet, client_addr["addr"])

    task = asyncio.ensure_future(mux_to_client())
    try:
        await reader.read()  # association lives as long as TCP control conn
    except Exception:
        pass
    finally:
        task.cancel()
        transport.close()
        mux.close_stream(st)


class Cfg:
    pass


async def main_async(cfg):
    mux = MuxConnection(cfg)
    server = await asyncio.start_server(
        lambda r, w: handle_socks(r, w, mux), cfg.socks_host, cfg.socks_port)
    print(f"VEIL/1 client SOCKS5 on {cfg.socks_host}:{cfg.socks_port} "
          f"-> {cfg.server_host}:{cfg.server_port} sni={cfg.sni}")
    async with server:
        await server.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="VEIL/1 client prototype")
    ap.add_argument("--socks", default="127.0.0.1:11080")
    ap.add_argument("--server", required=True, help="host:port")
    ap.add_argument("--uuid", required=True)
    ap.add_argument("--sni", default="www.microsoft.com")
    ap.add_argument("--cafile", default=None, help="CA / pinned cert to verify")
    ap.add_argument("--insecure", action="store_true",
                    help="skip cert verification (prototype self-signed only)")
    ap.add_argument("--padding", type=int, default=1, choices=[0, 1, 2])
    ap.add_argument("--resume-file", default=None,
                    help="persist resumption token here")
    args = ap.parse_args()

    cfg = Cfg()
    cfg.socks_host, _, p = args.socks.rpartition(":")
    cfg.socks_port = int(p)
    cfg.server_host, _, p = args.server.rpartition(":")
    cfg.server_port = int(p)
    cfg.uuid_bytes = uuid_mod.UUID(args.uuid).bytes
    cfg.sni, cfg.cafile, cfg.insecure = args.sni, args.cafile, args.insecure
    cfg.padding, cfg.resume_file = args.padding, args.resume_file
    cfg.resume_token = b""
    if args.resume_file and os.path.exists(args.resume_file):
        cfg.resume_token = open(args.resume_file, "rb").read().strip()
    asyncio.run(main_async(cfg))


if __name__ == "__main__":
    main()
