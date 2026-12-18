#!/usr/bin/env python3
"""Local SOCKS5 client for the mTLS SNI tunnel (PoC, stdlib only).

App -> SOCKS5 (this process) -> outer TLS 1.3 (SNI = cover domain,
client certificate presented) -> Nginx stream stage 1 (mTLS optional,
fingerprint allowlist) -> Nginx stream stage 2 (ssl_preread on the
*inner* ClientHello) -> target site:443.

The app's inner TLS bytes are relayed untouched, so the target SNI
only exists inside the outer TLS on the client -> Nginx leg. There is
no backend process: both relay stages are stock Nginx.

Use socks5h in apps (remote DNS): the hostname must reach this client
and, more importantly, the app must put it in the inner SNI. UDP
ASSOCIATE is refused on purpose so browsers fall back from QUIC to
TCP. Only CONNECT to port 443 is accepted, because stage 2 routes by
inner SNI to port 443.
"""
import argparse
import queue
import socket
import ssl
import struct
import sys
import threading
import time


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def read_socks_request(conn):
    """Return (host, port) for a SOCKS5 CONNECT, else raise."""
    ver, nmethods = recv_exact(conn, 2)
    if ver != 5:
        raise ValueError("not socks5")
    recv_exact(conn, nmethods)
    conn.sendall(b"\x05\x00")  # no auth; bind loopback only
    ver, cmd, _, atyp = recv_exact(conn, 4)
    if ver != 5 or cmd != 1:  # CONNECT only; UDP ASSOCIATE refused
        conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        raise ValueError(f"unsupported cmd {cmd}")
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(conn, 4))
    elif atyp == 3:
        host = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
    else:
        raise ValueError(f"bad atyp {atyp}")
    port = struct.unpack(">H", recv_exact(conn, 2))[0]
    return host, port


def relay(a, b):
    """Bidirectional relay with half-close propagation."""

    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t = threading.Thread(target=pump, args=(a, b), daemon=True)
    t.start()
    pump(b, a)
    t.join(timeout=5)


class OuterPool:
    """Pre-established outer TLS connections (mTLS handshake done).

    A pooled connection has already been routed by Nginx stage 1 into
    stage 2, where ssl_preread waits for the inner ClientHello. That
    means Nginx preread_timeout / proxy_timeout must exceed the pool
    idle timeout, or pooled connections die in stage 2.
    """

    def __init__(self, args, size, idle_timeout):
        self.args = args
        self.size = size
        self.idle_timeout = idle_timeout
        self.q = queue.Queue()
        self.inflight = 0
        self.lock = threading.Lock()
        if size > 0:
            threading.Thread(target=self._maintain, daemon=True).start()

    def _maintain(self):
        while True:
            self._evict_expired()
            with self.lock:
                need = self.size - self.q.qsize() - self.inflight
                if need > 0:
                    self.inflight += 1
            if need > 0:
                try:
                    conn = open_outer(self.args)
                    self.q.put((time.monotonic(), conn))
                except Exception as e:
                    log(f"pool refill failed: {type(e).__name__}: {e}")
                    time.sleep(2)
                finally:
                    with self.lock:
                        self.inflight -= 1
            else:
                time.sleep(0.2)

    def _evict_expired(self):
        now = time.monotonic()
        kept = []
        while True:
            try:
                ts, conn = self.q.get_nowait()
            except queue.Empty:
                break
            if now - ts > self.idle_timeout or _looks_dead(conn):
                _close(conn)
            else:
                kept.append((ts, conn))
        for item in kept:
            self.q.put(item)

    def checkout(self):
        """Return a pooled connection, or None if the pool is empty."""
        while True:
            try:
                ts, conn = self.q.get_nowait()
            except queue.Empty:
                return None
            if time.monotonic() - ts > self.idle_timeout or _looks_dead(conn):
                _close(conn)
                continue
            return conn


def _looks_dead(conn):
    """Idle pooled tunnel should carry no app data.

    TLS 1.3 session tickets arrive post-handshake and make the socket
    readable, so a plain select() would discard every pooled
    connection. A non-blocking recv lets the TLS stack consume tickets
    internally (SSLSocket rejects MSG_PEEK); only real app data or
    EOF means dead/junk. No app data is expected before checkout, so
    consuming a byte here is harmless.
    """
    try:
        if conn.pending() > 0:
            return True
        conn.settimeout(0)
        try:
            conn.recv(1)
        except (ssl.SSLWantReadError, BlockingIOError):
            return False
        return True  # EOF (b"") or unexpected app data
    except (OSError, ValueError):
        return True
    finally:
        try:
            conn.settimeout(None)
        except OSError:
            pass


def _close(conn):
    try:
        conn.close()
    except OSError:
        pass


def open_outer(args):
    """Outer TLS 1.3 to the cover domain, presenting the device cert."""
    ctx = ssl.create_default_context(cafile=args.ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    # Offer like a browser; Nginx ssl_alpn http/1.1 still selects
    # http/1.1, which is what stage 1 forwards to the cover backend.
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    raw = socket.create_connection((args.server_host, args.server_port),
                                   timeout=15)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=args.sni)
    except Exception:
        raw.close()
        raise
    tls.settimeout(None)
    return tls


# OS captive-portal / connectivity probes use plain HTTP on port 80,
# which this tunnel cannot carry (stage 2 routes by inner TLS SNI).
# With --answer-connectivity-checks these known probe hosts are
# answered locally so the OS does not mark the network as offline.
# Trade-off: the OS then reports "online" even if the tunnel is down.
PROBE_RESPONSES = {
    "connectivitycheck.gstatic.com":
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
        b"Connection: close\r\n\r\n",
    "clients3.google.com":
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
        b"Connection: close\r\n\r\n",
    "captive.apple.com":
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Content-Length: 68\r\nConnection: close\r\n\r\n"
        b"<HTML><HEAD><TITLE>Success</TITLE></HEAD>"
        b"<BODY>Success</BODY></HTML>",
    "www.msftconnecttest.com":
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 22\r\nConnection: close\r\n\r\n"
        b"Microsoft Connect Test",
    "detectportal.firefox.com":
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 8\r\nConnection: close\r\n\r\n"
        b"success\n",
}


def answer_probe(conn, host):
    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = conn.recv(4096)
        if not chunk:
            return
        data += chunk
    conn.sendall(PROBE_RESPONSES[host])
    log(f"answered connectivity check {host} locally")


def handle(conn, args, pool):
    try:
        conn.settimeout(15)
        host, port = read_socks_request(conn)
        if (port == 80 and args.answer_connectivity_checks
                and host.lower() in PROBE_RESPONSES):
            answer_probe(conn, host.lower())
            return
        if port != 443:
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            log(f"rejected {host}:{port} (only port 443 supported)")
            return
        tls = pool.checkout() if pool else None
        if tls is None:
            tls = open_outer(args)
        # Only now tell the app the connection is up: its inner
        # ClientHello cannot race ahead of the outer tunnel.
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        conn.settimeout(None)
        try:
            relay(conn, tls)
        finally:
            _close(tls)
    except Exception as e:
        log(f"conn failed: {type(e).__name__}: {e}")
        try:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except OSError:
            pass
    finally:
        _close(conn)


def split_host_port(value):
    host, _, port = value.rpartition(":")
    if not host or not port:
        raise SystemExit(f"expected host:port, got {value!r}")
    return host.strip("[]"), int(port)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:1080")
    ap.add_argument("--server", required=True, help="cover host:port to dial")
    ap.add_argument("--sni", help="outer SNI (default: server host)")
    ap.add_argument("--cert", required=True, help="device client certificate")
    ap.add_argument("--key", required=True, help="device client private key")
    ap.add_argument("--ca-file",
                    help="CA bundle for verifying the cover cert "
                         "(default: system roots; use for self-signed tests)")
    ap.add_argument("--pool", type=int, default=0,
                    help="pre-established outer connections to keep ready "
                         "(default 0; try 4). Nginx preread_timeout and "
                         "proxy_timeout must exceed --pool-idle-timeout")
    ap.add_argument("--pool-idle-timeout", type=float, default=120,
                    help="seconds before a pooled connection is discarded")
    ap.add_argument("--answer-connectivity-checks", action="store_true",
                    help="answer known OS connectivity-probe hosts "
                         "(port 80) locally with a canned success "
                         "response instead of rejecting them; the OS "
                         "will report online even if the tunnel is down")
    args = ap.parse_args()

    args.server_host, args.server_port = split_host_port(args.server)
    args.sni = args.sni or args.server_host
    listen_host, listen_port = split_host_port(args.listen)

    pool = OuterPool(args, args.pool, args.pool_idle_timeout) \
        if args.pool > 0 else None

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(128)
    actual = srv.getsockname()
    log(f"socks5 on {actual[0]}:{actual[1]}, outer {args.server} "
        f"sni={args.sni} pool={args.pool}")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, args, pool),
                         daemon=True).start()


if __name__ == "__main__":
    main()
