#!/usr/bin/env python3
"""Local simulation test for the mTLS SNI tunnel PoC.

This is NOT real Nginx (the sandbox has none). It simulates the two
stock-Nginx stream stages in Python:

  stage1: TLS 1.3 termination on cover.test, mTLS optional, route by
          client-cert SHA1 fingerprint allowlist
  stage2: parse inner ClientHello SNI, forward untouched to target
  cover:  plain HTTP backend that non-allowlisted clients land on
  target: local HTTPS site (target.test)

Certificates are generated in a temp dir (via ../scripts/make-certs.sh for the
CA/devices) and never packaged. Assertions cover: allowlisted device
reaches target with outer SNI = cover only and inner SNI seen only by
stage2/target; no-cert lands on cover; same-CA but unlisted device
lands on cover; UDP ASSOCIATE and non-443 CONNECT are refused.
"""
import base64
import hashlib
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORDS = {"outer_sni": [], "routes": [], "inner_sni": [], "target_sni": []}
LOCK = threading.Lock()


def record(key, value):
    with LOCK:
        RECORDS[key].append(value)


def snapshot(key):
    with LOCK:
        return list(RECORDS[key])


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}: {name}" + (f" ({detail})" if detail else ""))
    if not cond:
        raise SystemExit(1)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def relay(a, b, first_from_a=b""):
    def pump(src, dst, first=b""):
        try:
            if first:
                dst.sendall(first)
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

    t = threading.Thread(target=pump, args=(a, b, first_from_a), daemon=True)
    t.start()
    pump(b, a)
    t.join(timeout=5)


def parse_sni(buf):
    """Parse SNI from a TLS ClientHello record; None if incomplete/absent.

    Returns (complete, sni_or_None). Raises ValueError on garbage.
    """
    if len(buf) < 5:
        return False, None
    if buf[0] != 0x16:
        raise ValueError("not a TLS handshake record")
    rec_len = int.from_bytes(buf[3:5], "big")
    if len(buf) < 5 + rec_len:
        return False, None
    hs = buf[5:5 + rec_len]
    if len(hs) < 4 or hs[0] != 0x01:
        raise ValueError("not ClientHello")
    hs_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + hs_len:
        # Fragmented across records: caller keeps reading; our test
        # ClientHellos fit in one record, so treat as incomplete.
        return False, None
    p = 4 + 2 + 32  # handshake hdr + version + random
    p += 1 + hs[p]  # session id
    p += 2 + int.from_bytes(hs[p:p + 2], "big")  # cipher suites
    p += 1 + hs[p]  # compression methods
    if p + 2 > len(hs):
        return True, None
    ext_total = int.from_bytes(hs[p:p + 2], "big")
    p += 2
    end = min(p + ext_total, len(hs))
    while p + 4 <= end:
        ext_type = int.from_bytes(hs[p:p + 2], "big")
        ext_len = int.from_bytes(hs[p + 2:p + 4], "big")
        ext = hs[p + 4:p + 4 + ext_len]
        if ext_type == 0 and len(ext) >= 5:  # server_name
            name_len = int.from_bytes(ext[3:5], "big")
            return True, ext[5:5 + name_len].decode()
        p += 4 + ext_len
    return True, None


def serve(sock, handler):
    while True:
        try:
            conn, addr = sock.accept()
        except OSError:
            return
        threading.Thread(target=handler, args=(conn, addr), daemon=True).start()


def listen_ephemeral():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(128)
    return s, s.getsockname()[1]


def fingerprint_of_pem(path):
    text = open(path).read()
    b64 = "".join(line.strip() for line in text.splitlines()
                  if line and "-----" not in line)
    return hashlib.sha1(base64.b64decode(b64)).hexdigest()


def self_signed(tmp, name, dns):
    key = os.path.join(tmp, f"{name}.key")
    crt = os.path.join(tmp, f"{name}.crt")
    run(["openssl", "ecparam", "-genkey", "-name", "prime256v1",
         "-noout", "-out", key])
    run(["openssl", "req", "-x509", "-new", "-key", key, "-sha256",
         "-days", "2", "-subj", f"/CN={dns}",
         "-addext", f"subjectAltName=DNS:{dns}", "-out", crt])
    return crt, key


def main():
    tmp = tempfile.mkdtemp(prefix="mtls-sni-test-")
    print(f"temp dir: {tmp}")

    # CA + two devices via the shipped script.
    out = run([os.path.join(ROOT, "scripts", "make-certs.sh"),
               os.path.join(tmp, "pki"), "laptop", "stranger"]).stdout
    print(out)
    pki = os.path.join(tmp, "pki")
    laptop_fp = fingerprint_of_pem(os.path.join(pki, "laptop.crt"))
    check("make-certs.sh prints nginx-format fingerprint",
          f'"SUCCESS:{laptop_fp}"' in out)
    for dev in ("laptop", "stranger"):
        mode = os.stat(os.path.join(pki, f"{dev}.key")).st_mode & 0o777
        check(f"{dev}.key mode 600", mode == 0o600, oct(mode))
    # Refuses overwrite.
    again = subprocess.run([os.path.join(ROOT, "scripts", "make-certs.sh"), pki, "laptop"],
                           capture_output=True, text=True)
    check("make-certs.sh refuses overwrite", again.returncode != 0)

    cover_crt, cover_key = self_signed(tmp, "cover", "cover.test")
    target_crt, target_key = self_signed(tmp, "target", "target.test")

    # --- target HTTPS site ---
    target_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    target_ctx.load_cert_chain(target_crt, target_key)
    target_ctx.set_alpn_protocols(["http/1.1"])
    target_ctx.sni_callback = lambda s, name, c: record("target_sni", name)

    def handle_target(conn, addr):
        try:
            conn.settimeout(10)
            tls = target_ctx.wrap_socket(conn, server_side=True)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = tls.recv(4096)
                if not chunk:
                    return
                req += chunk
            body = b"hello-target"
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                        str(len(body)).encode() +
                        b"\r\nConnection: close\r\n\r\n" + body)
            tls.close()
        except (OSError, ssl.SSLError):
            pass

    target_srv, target_port = listen_ephemeral()
    threading.Thread(target=serve, args=(target_srv, handle_target),
                     daemon=True).start()

    # --- cover HTTP backend ---
    def handle_cover(conn, addr):
        try:
            conn.settimeout(5)
            conn.recv(65536)  # HTTP request, or inner ClientHello junk
            body = b"cover-site"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                         str(len(body)).encode() +
                         b"\r\nConnection: close\r\n\r\n" + body)
        except OSError:
            pass
        finally:
            conn.close()

    cover_srv, cover_port = listen_ephemeral()
    threading.Thread(target=serve, args=(cover_srv, handle_cover),
                     daemon=True).start()

    # --- stage 2 simulator: preread inner SNI, forward untouched ---
    def handle_stage2(conn, addr):
        try:
            conn.settimeout(15)
            buf = b""
            while True:
                complete, sni = parse_sni(buf)
                if complete:
                    break
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 64 * 1024:
                    return
            record("inner_sni", sni)
            if (not sni or sni == "localhost" or sni.endswith(
                    (".local", ".internal", ".lan", ".home", ".localhost"))):
                conn.close()
                return
            # Real Nginx would dial sni:443; simulation maps to local target.
            upstream = socket.create_connection(("127.0.0.1", target_port),
                                                timeout=10)
            conn.settimeout(None)
            upstream.settimeout(None)
            relay(conn, upstream, first_from_a=buf)
            upstream.close()
        except (OSError, ValueError) as e:
            print(f"stage2 error {type(e).__name__}: {e}", flush=True)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    stage2_srv, stage2_port = listen_ephemeral()
    threading.Thread(target=serve, args=(stage2_srv, handle_stage2),
                     daemon=True).start()

    # --- stage 1 simulator: outer TLS 1.3 + mTLS optional + allowlist ---
    stage1_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    stage1_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    stage1_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    stage1_ctx.load_cert_chain(cover_crt, cover_key)
    stage1_ctx.load_verify_locations(cafile=os.path.join(pki, "ca.crt"))
    stage1_ctx.verify_mode = ssl.CERT_OPTIONAL
    stage1_ctx.set_alpn_protocols(["http/1.1"])
    stage1_ctx.sni_callback = lambda s, name, c: record("outer_sni", name)
    allowlist = {laptop_fp}

    def handle_stage1(conn, addr):
        try:
            conn.settimeout(15)
            tls = stage1_ctx.wrap_socket(conn, server_side=True)
            der = tls.getpeercert(binary_form=True)
            fp = hashlib.sha1(der).hexdigest() if der else None
            to_proxy = fp in allowlist
            record("routes", "proxy" if to_proxy else "cover")
            upstream = socket.create_connection(
                ("127.0.0.1", stage2_port if to_proxy else cover_port),
                timeout=10)
            tls.settimeout(None)
            upstream.settimeout(None)
            relay(tls, upstream)
            upstream.close()
            tls.close()
        except (OSError, ssl.SSLError):
            pass

    stage1_srv, stage1_port = listen_ephemeral()
    threading.Thread(target=serve, args=(stage1_srv, handle_stage1),
                     daemon=True).start()

    clients = []

    def start_client(device, pool=0):
        # MTLS_CLIENT_BIN: run a prebuilt client binary (e.g. the Go
        # client) instead of client.py. Flags are identical.
        client_bin = os.environ.get("MTLS_CLIENT_BIN")
        cmd = ([client_bin] if client_bin else
               [sys.executable, os.path.join(ROOT, "client", "python", "client.py")]) + [
               "--listen", "127.0.0.1:0",
               "--server", f"127.0.0.1:{stage1_port}",
               "--sni", "cover.test",
               "--cert", os.path.join(pki, f"{device}.crt"),
               "--key", os.path.join(pki, f"{device}.key"),
               "--ca-file", cover_crt,
               "--pool", str(pool),
               "--answer-connectivity-checks"]
        errpath = os.path.join(tmp, f"client-{device}-{len(clients)}.log")
        errfile = open(errpath, "w+")
        proc = subprocess.Popen(cmd, stderr=errfile, text=True)
        clients.append((proc, errpath))
        line = ""
        for _ in range(50):
            errfile.seek(0)
            line = errfile.readline()
            if line:
                break
            time.sleep(0.1)
        m = re.search(r"socks5 on 127\.0\.0\.1:(\d+)", line)
        if not m:
            raise SystemExit(f"client failed to start: {line}")
        return proc, int(m.group(1))

    def curl_via_socks(socks_port):
        env = {k: v for k, v in os.environ.items()
               if "proxy" not in k.lower()}
        return subprocess.run(
            ["curl", "-sS", "--max-time", "10",
             "--cacert", target_crt,
             "--socks5-hostname", f"127.0.0.1:{socks_port}",
             "https://target.test/"],
            capture_output=True, text=True, env=env)

    try:
        # 1) Allowlisted device, with prebuilt pool.
        _, socks_port = start_client("laptop", pool=2)
        deadline = time.time() + 5
        while time.time() < deadline and len(snapshot("routes")) < 2:
            time.sleep(0.1)
        check("pool pre-established 2 outer connections",
              len(snapshot("routes")) >= 2, str(snapshot("routes")))

        r = curl_via_socks(socks_port)
        check("allowlisted device reaches target",
              r.returncode == 0 and "hello-target" in r.stdout,
              f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r} "
              f"records={RECORDS}")
        check("outer SNI only cover.test",
              set(snapshot("outer_sni")) == {"cover.test"},
              str(snapshot("outer_sni")))
        check("inner SNI seen by stage2/target only as target.test",
              snapshot("inner_sni") and
              set(snapshot("inner_sni")) == {"target.test"} and
              set(snapshot("target_sni")) == {"target.test"},
              f"inner={snapshot('inner_sni')} target={snapshot('target_sni')}")

        r2 = curl_via_socks(socks_port)
        check("second request via pool/replenish succeeds",
              r2.returncode == 0 and "hello-target" in r2.stdout,
              f"rc={r2.returncode} err={r2.stderr!r}")
        deadline = time.time() + 5
        while time.time() < deadline and snapshot("routes").count("proxy") < 4:
            time.sleep(0.1)
        check("pool replenished after checkout (2 initial + 2 refill)",
              snapshot("routes").count("proxy") >= 4,
              str(snapshot("routes")))

        # 2) No client certificate -> cover website, no proxy.
        ctx = ssl.create_default_context(cafile=cover_crt)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
        raw = socket.create_connection(("127.0.0.1", stage1_port), timeout=10)
        tls = ctx.wrap_socket(raw, server_hostname="cover.test")
        tls.sendall(b"GET / HTTP/1.1\r\nHost: cover.test\r\n"
                    b"Connection: close\r\n\r\n")
        resp = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            resp += chunk
        tls.close()
        routes_before_stranger = len(snapshot("routes"))
        check("no-cert connection lands on cover site",
              b"cover-site" in resp, resp[:120].decode(errors="replace"))
        check("no-cert route recorded as cover",
              "cover" in snapshot("routes"), str(snapshot("routes")))

        # 3) Same CA but fingerprint not allowlisted -> cover, no proxy.
        target_hits_before = len(snapshot("target_sni"))
        _, stranger_socks = start_client("stranger", pool=0)
        r3 = curl_via_socks(stranger_socks)
        check("unlisted device cannot reach target",
              r3.returncode != 0 and "hello-target" not in r3.stdout,
              f"rc={r3.returncode} out={r3.stdout!r}")
        check("unlisted device routed to cover",
              "cover" in snapshot("routes")[routes_before_stranger:],
              str(snapshot("routes")))
        check("target not contacted by unlisted device",
              len(snapshot("target_sni")) == target_hits_before)

        # 4) UDP ASSOCIATE refused; non-443 CONNECT refused.
        def socks_raw(cmd, port):
            s = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"
            s.sendall(bytes([5, cmd, 0, 3, 11]) + b"target.test" +
                      port.to_bytes(2, "big"))
            resp = s.recv(10)
            s.close()
            return resp[1] if len(resp) >= 2 else None

        check("UDP ASSOCIATE refused (code 7)", socks_raw(3, 443) == 7)
        check("non-443 CONNECT refused (code 2)", socks_raw(1, 8443) == 2)

        # 5) Connectivity probe host on port 80 answered locally.
        s = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        probe_host = b"connectivitycheck.gstatic.com"
        s.sendall(bytes([5, 1, 0, 3, len(probe_host)]) + probe_host +
                  (80).to_bytes(2, "big"))
        resp = s.recv(10)
        check("probe CONNECT accepted (code 0)",
              len(resp) >= 2 and resp[1] == 0, repr(resp))
        s.sendall(b"GET /generate_204 HTTP/1.1\r\n"
                  b"Host: connectivitycheck.gstatic.com\r\n"
                  b"Connection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        check("probe answered locally with 204",
              data.startswith(b"HTTP/1.1 204"), repr(data[:60]))

        print("\nALL TESTS PASSED")
        print(f"records: {RECORDS}")
    finally:
        for proc, errpath in clients:
            print(f"--- {errpath} ---")
            try:
                print(open(errpath).read())
            except OSError:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
