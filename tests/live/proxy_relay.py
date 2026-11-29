#!/usr/bin/env python3
"""Minimal SOCKS 5 / HTTP CONNECT relay for testing i2np.ntcp.proxy.

Listens on loopback only and relays each CONNECT to its IP-literal target.
Records counts, never addresses, and writes them to --summary every few
seconds and on exit. For tests only: it has no access control beyond the
optional SOCKS 5 user name and password.

    python3 tests/live/proxy_relay.py --port 18050 --mode socks5 --summary /tmp/relay.json
"""

import argparse
import asyncio
import ipaddress
import json
import signal
import struct
import time


class Stats:
    def __init__(self):
        self.started = time.time()
        self.accepted = 0
        self.connected = 0
        self.failed = 0
        self.rejected = 0
        self.auth_failures = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.connect_ms = []
        self.non_ip_targets = 0

    def as_dict(self):
        times = sorted(self.connect_ms)
        median = times[len(times) // 2] if times else None
        return {"uptimeSeconds": round(time.time() - self.started), "accepted": self.accepted,
                "connected": self.connected, "upstreamFailed": self.failed,
                "protocolRejected": self.rejected, "authFailures": self.auth_failures,
                "nonIpTargets": self.non_ip_targets, "bytesClientToPeer": self.bytes_up,
                "bytesPeerToClient": self.bytes_down, "medianUpstreamConnectMs": median}


async def pipe(reader, writer, stats, up):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            if up:
                stats.bytes_up += len(data)
            else:
                stats.bytes_down += len(data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def open_upstream(host, port, stats, timeout):
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        stats.failed += 1
        return None
    stats.connected += 1
    stats.connect_ms.append(int((time.monotonic() - start) * 1000))
    return reader, writer


async def handle_socks5(reader, writer, args, stats):
    head = await reader.readexactly(2)
    methods = await reader.readexactly(head[1])
    if head[0] != 5:
        stats.rejected += 1
        return
    want = 2 if args.user else 0
    if want not in methods:
        writer.write(b"\x05\xff")
        stats.rejected += 1
        return
    writer.write(bytes([5, want]))
    if want == 2:
        ver, ulen = await reader.readexactly(2)
        user = await reader.readexactly(ulen)
        plen = (await reader.readexactly(1))[0]
        password = await reader.readexactly(plen)
        ok = user.decode() == args.user and password.decode() == args.password
        writer.write(bytes([1, 0 if ok else 1]))
        if not ok:
            stats.auth_failures += 1
            return
    ver, cmd, _, atyp = await reader.readexactly(4)
    if atyp == 1:
        host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
    elif atyp == 4:
        host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
    elif atyp == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("ascii", "replace")
        stats.non_ip_targets += 1
    else:
        writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
        stats.rejected += 1
        return
    (port,) = struct.unpack(">H", await reader.readexactly(2))
    if cmd != 1:
        writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        stats.rejected += 1
        return
    upstream = await open_upstream(host, port, stats, args.connect_timeout)
    if upstream is None:
        writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
        return
    writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    await writer.drain()
    await relay(reader, writer, upstream, stats)


async def handle_http(reader, writer, args, stats):
    head = await reader.readuntil(b"\r\n\r\n")
    line = head.split(b"\r\n", 1)[0].decode("ascii", "replace").split()
    if len(line) != 3 or line[0] != "CONNECT":
        writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        stats.rejected += 1
        return
    host, _, port = line[1].rpartition(":")
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        stats.non_ip_targets += 1
    upstream = await open_upstream(host, int(port), stats, args.connect_timeout)
    if upstream is None:
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        return
    writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    await writer.drain()
    await relay(reader, writer, upstream, stats)


async def relay(reader, writer, upstream, stats):
    up_reader, up_writer = upstream
    await asyncio.gather(pipe(reader, up_writer, stats, True), pipe(up_reader, writer, stats, False))


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--mode", choices=("socks5", "http"), default="socks5")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--connect-timeout", type=float, default=15)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    stats = Stats()
    handler = handle_socks5 if args.mode == "socks5" else handle_http

    async def serve(reader, writer):
        stats.accepted += 1
        try:
            await handler(reader, writer, args, stats)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError, ValueError):
            stats.rejected += 1
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def save():
        with open(args.summary, "w") as out:
            json.dump(dict(stats.as_dict(), mode=args.mode), out, indent=2)

    server = await asyncio.start_server(serve, "127.0.0.1", args.port)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    print(json.dumps({"event": "listening", "port": args.port, "mode": args.mode}), flush=True)
    while not stop.is_set():
        save()
        try:
            await asyncio.wait_for(stop.wait(), 5)
        except asyncio.TimeoutError:
            pass
    server.close()
    save()


if __name__ == "__main__":
    asyncio.run(main())
