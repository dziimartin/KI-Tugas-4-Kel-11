import os
import sys
import base64
import argparse
import socket
import struct
import json
import time
import hashlib
from typing import Tuple, Optional, Dict, Any

from tugas2 import (
    bytes_to_bits, bits_to_bytes,
    pad_text, unpad_text,
    des_encrypt_block, des_decrypt_block,
    generate_subkeys,
)
from diffie_hellman import DiffieHellman, derive_des_key

BLOCK_SIZE = 8

# ============================================================
#                   RSA DIGITAL SIGNATURE
# ============================================================

def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, 'big')

def _int_to_bytes(x: int, length: int | None = None) -> bytes:
    if length is None:
        length = (x.bit_length() + 7) // 8 or 1
    return x.to_bytes(length, 'big')

def _egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = _egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def _modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("no modular inverse")
    return x % m

def _is_prime(n: int, k: int = 40) -> bool:
    """Miller-Rabin primality test (educational)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = 2 + os.urandom(1)[0] % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _generate_prime(bits: int) -> int:
    while True:
        candidate = os.urandom(bits // 8)
        num = int.from_bytes(candidate, 'big')
        num |= (1 << (bits - 1)) | 1  # force size+odd
        if _is_prime(num):
            return num

def rsa_generate_keypair(bits: int = 1024, e: int = 65537):
    """Return (pub, priv) where pub=(n,e), priv=(n,d)."""
    half = bits // 2
    p = _generate_prime(half)
    q = _generate_prime(bits - half)
    while q == p:
        q = _generate_prime(bits - half)

    n = p * q
    phi = (p - 1) * (q - 1)

    if phi % e == 0:
        return rsa_generate_keypair(bits, e)

    d = _modinv(e, phi)
    return (n, e), (n, d)

def rsa_sign(priv: tuple[int, int], message: bytes) -> bytes:
    """
    Very simple RSA signature:
    sig = H(m)^d mod n
    """
    n, d = priv
    h = hashlib.sha256(message).digest()
    h_int = _bytes_to_int(h)
    sig_int = pow(h_int, d, n)
    return _int_to_bytes(sig_int, (n.bit_length() + 7) // 8)

def rsa_verify(pub: tuple[int, int], message: bytes, signature: bytes) -> bool:
    n, e = pub
    try:
        sig_int = _bytes_to_int(signature)
        h_int = pow(sig_int, e, n)
        expected = _bytes_to_int(hashlib.sha256(message).digest())
        # Apply modular reduction to expected hash since RSA inherently reduces mod n
        expected = expected % n
        return h_int == expected
    except Exception:
        return False

def load_rsa_key(path: str) -> tuple[int, int]:
    """
    Load RSA key from JSON:
    {"n": "...int...", "e": "...int..."}   for public
    {"n": "...int...", "d": "...int..."}   for private
    """
    with open(path, 'r', encoding='utf-8') as f:
        obj = json.load(f)
    n = int(obj["n"])
    if "d" in obj:
        return (n, int(obj["d"]))
    return (n, int(obj["e"]))

def save_rsa_key(path: str, key: tuple[int, int], is_private: bool):
    n, x = key
    obj = {"n": str(n)}
    obj["d" if is_private else "e"] = str(x)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(obj, f)

def canonical_dh_payload(msg: Dict[str, Any]) -> bytes:
    """
    Canonical bytes for signature:
    only sign stable fields DH: p,g,public_key.
    """
    payload = {
        "p": msg.get("p"),
        "g": msg.get("g"),
        "public_key": msg.get("public_key"),
    }
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')


# ============================================================
#                       DES-CBC
# ============================================================

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def des_cbc_encrypt(plaintext: bytes, key: str) -> bytes:
    """Encrypt bytes with DES-CBC. Returns bytes: IV || ciphertext."""
    if not isinstance(key, str):
        key = key.decode("utf-8")
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters")

    subkeys = generate_subkeys(key)
    iv = os.urandom(BLOCK_SIZE)

    pt = pad_text(plaintext)
    prev = iv
    out = bytearray()

    for i in range(0, len(pt), BLOCK_SIZE):
        block = pt[i:i+BLOCK_SIZE]
        x = _xor_bytes(block, prev)
        bits = bytes_to_bits(x)
        enc_bits = des_encrypt_block(bits, subkeys)
        ct_block = bits_to_bytes(enc_bits)
        out.extend(ct_block)
        prev = ct_block

    return iv + bytes(out)

def des_cbc_decrypt(iv_ct: bytes, key: str) -> bytes:
    if len(iv_ct) < BLOCK_SIZE:
        raise ValueError("ciphertext too short")
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters")

    iv, ct = iv_ct[:BLOCK_SIZE], iv_ct[BLOCK_SIZE:]
    subkeys = generate_subkeys(key)
    prev = iv
    out = bytearray()

    for i in range(0, len(ct), BLOCK_SIZE):
        ct_block = ct[i:i+BLOCK_SIZE]
        bits = bytes_to_bits(ct_block)
        dec_bits = des_decrypt_block(bits, subkeys)
        dec = bits_to_bytes(dec_bits)
        pt_block = _xor_bytes(dec, prev)
        out.extend(pt_block)
        prev = ct_block

    return unpad_text(bytes(out))


# ============================================================
#                       TCP helpers
# ============================================================

def _send_framed(conn: socket.socket, data: bytes) -> None:
    conn.sendall(struct.pack('!I', len(data)) + data)

def _recv_framed(conn: socket.socket) -> bytes:
    hdr = _recvn(conn, 4)
    if not hdr:
        return b''
    (length,) = struct.unpack('!I', hdr)
    return _recvn(conn, length)

def _recvn(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


# ============================================================
#                     DH + RSA Handshake
# ============================================================

def tcp_dh_handshake_client(
    conn: socket.socket,
    bits: int = 512,
    rsa_priv: Optional[tuple[int, int]] = None,
    peer_rsa_pub: Optional[tuple[int, int]] = None
) -> str:
    """
    Client-side DH handshake for TCP.
    Optionally signs init with rsa_priv and verifies server with peer_rsa_pub.
    Returns derived 8-byte DES key.
    """
    alice = DiffieHellman(bits=bits)
    alice_pub = alice.generate_keys()

    handshake_msg = {
        'p': alice.p,
        'g': alice.g,
        'public_key': alice_pub
    }

    # sign init if private key provided
    if rsa_priv:
        sig = rsa_sign(rsa_priv, canonical_dh_payload(handshake_msg))
        handshake_msg["sig"] = base64.b64encode(sig).decode("utf-8")

    handshake_json = json.dumps(handshake_msg)
    _send_framed(conn, handshake_json.encode('utf-8'))

    bob_data = _recv_framed(conn)
    if not bob_data:
        raise RuntimeError("Server sent empty response (connection closed)")
    bob_msg = json.loads(bob_data.decode('utf-8'))

    # verify server signature if peer key provided
    if peer_rsa_pub:
        if "sig" not in bob_msg:
            raise RuntimeError("Server did not send signature")
        sig_b = base64.b64decode(bob_msg["sig"])
        ok = rsa_verify(peer_rsa_pub, canonical_dh_payload(bob_msg), sig_b)
        if not ok:
            raise RuntimeError("Bad RSA signature from server (MITM?)")
        print("[TCP DH CLIENT] Server signature OK")

    bob_pub = bob_msg['public_key']
    shared_secret = alice.compute_shared_secret(bob_pub)
    des_key = derive_des_key(shared_secret)

    print(f"[TCP DH CLIENT] Handshake complete. Derived DES key: {des_key!r}")
    return des_key


def tcp_dh_handshake_server(
    conn: socket.socket,
    rsa_priv: Optional[tuple[int, int]] = None,
    peer_rsa_pub: Optional[tuple[int, int]] = None
) -> str:
    """
    Server-side DH handshake for TCP.
    Optionally verifies client init with peer_rsa_pub and signs response with rsa_priv.
    Returns derived 8-byte DES key.
    """
    alice_data = _recv_framed(conn)
    alice_msg = json.loads(alice_data.decode('utf-8'))

    # verify client signature if peer key provided
    if peer_rsa_pub:
        if "sig" not in alice_msg:
            raise RuntimeError("Client did not send signature")
        sig_b = base64.b64decode(alice_msg["sig"])
        ok = rsa_verify(peer_rsa_pub, canonical_dh_payload(alice_msg), sig_b)
        if not ok:
            raise RuntimeError("Bad RSA signature from client")
        print("[TCP DH SERVER] Client signature OK")

    bob = DiffieHellman(p=alice_msg['p'], g=alice_msg['g'])
    bob_pub = bob.generate_keys()

    bob_response = {
        'p': bob.p,
        'g': bob.g,
        'public_key': bob_pub
    }

    # sign response if private key provided
    if rsa_priv:
        sig = rsa_sign(rsa_priv, canonical_dh_payload(bob_response))
        bob_response["sig"] = base64.b64encode(sig).decode("utf-8")

    _send_framed(conn, json.dumps(bob_response).encode('utf-8'))

    alice_pub = alice_msg['public_key']
    shared_secret = bob.compute_shared_secret(alice_pub)
    des_key = derive_des_key(shared_secret)

    print(f"[TCP DH SERVER] Handshake complete. Derived DES key: {des_key!r}")
    return des_key


# ================= DH Handshake for UDP =================

def udp_dh_handshake_client(
    sock: socket.socket,
    server_addr: Tuple[str, int],
    bits: int = 512,
    rsa_priv: Optional[tuple[int, int]] = None,
    peer_rsa_pub: Optional[tuple[int, int]] = None
) -> str:
    """Client-side DH handshake for UDP with optional RSA signature"""
    # Connect the UDP socket to establish proper bidirectional communication
    sock.connect(server_addr)
    
    alice = DiffieHellman(bits=bits)
    alice_pub = alice.generate_keys()

    handshake_msg = {
        'p': alice.p,
        'g': alice.g,
        'public_key': alice_pub
    }

    if rsa_priv:
        sig = rsa_sign(rsa_priv, canonical_dh_payload(handshake_msg))
        handshake_msg["sig"] = base64.b64encode(sig).decode("utf-8")

    handshake_json = json.dumps(handshake_msg)
    sock.send(handshake_json.encode('utf-8'))

    sock.settimeout(5.0)
    bob_data = sock.recv(65535)
    bob_msg = json.loads(bob_data.decode('utf-8'))

    if peer_rsa_pub:
        if "sig" not in bob_msg:
            raise RuntimeError("Server did not send signature")
        sig_b = base64.b64decode(bob_msg["sig"])
        ok = rsa_verify(peer_rsa_pub, canonical_dh_payload(bob_msg), sig_b)
        if not ok:
            raise RuntimeError("Bad RSA signature from server")
        print("[UDP DH CLIENT] Server signature OK")

    bob_pub = bob_msg['public_key']
    shared_secret = alice.compute_shared_secret(bob_pub)
    des_key = derive_des_key(shared_secret)

    print(f"[UDP DH CLIENT] Handshake complete. Derived DES key: {des_key!r}")
    return des_key


def udp_dh_handshake_server(
    sock: socket.socket,
    timeout: float = 5.0,
    rsa_priv: Optional[tuple[int, int]] = None,
    peer_rsa_pub: Optional[tuple[int, int]] = None
) -> Tuple[str, Tuple[str, int]]:
    """
    Server-side DH handshake for UDP with optional RSA signature
    Returns (des_key, client_addr)
    """
    sock.settimeout(timeout)
    alice_data, alice_addr = sock.recvfrom(65535)
    alice_msg = json.loads(alice_data.decode('utf-8'))

    if peer_rsa_pub:
        if "sig" not in alice_msg:
            raise RuntimeError("Client did not send signature")
        sig_b = base64.b64decode(alice_msg["sig"])
        ok = rsa_verify(peer_rsa_pub, canonical_dh_payload(alice_msg), sig_b)
        if not ok:
            raise RuntimeError("Bad RSA signature from client")
        print("[UDP DH SERVER] Client signature OK")

    bob = DiffieHellman(p=alice_msg['p'], g=alice_msg['g'])
    bob_pub = bob.generate_keys()

    bob_response = {
        'p': bob.p,
        'g': bob.g,
        'public_key': bob_pub
    }
    if rsa_priv:
        sig = rsa_sign(rsa_priv, canonical_dh_payload(bob_response))
        bob_response["sig"] = base64.b64encode(sig).decode("utf-8")

    sock.sendto(json.dumps(bob_response).encode('utf-8'), alice_addr)

    alice_pub = alice_msg['public_key']
    shared_secret = bob.compute_shared_secret(alice_pub)
    des_key = derive_des_key(shared_secret)

    print(f"[UDP DH SERVER] Handshake complete. Derived DES key: {des_key!r}")
    return des_key, alice_addr


# ================= DH Handshake for HTTP =================

def http_dh_handshake_client(
    host: str,
    port: int,
    bits: int = 512,
    rsa_priv: Optional[tuple[int, int]] = None,
    peer_rsa_pub: Optional[tuple[int, int]] = None
) -> str:
    """Client-side DH handshake for HTTP with optional RSA signature"""
    import http.client

    alice = DiffieHellman(bits=bits)
    alice_pub = alice.generate_keys()

    handshake_msg = {
        'p': alice.p,
        'g': alice.g,
        'public_key': alice_pub
    }
    if rsa_priv:
        sig = rsa_sign(rsa_priv, canonical_dh_payload(handshake_msg))
        handshake_msg["sig"] = base64.b64encode(sig).decode("utf-8")

    handshake_json = json.dumps(handshake_msg)

    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.request("POST", "/dh_init", body=handshake_json, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    bob_data = resp.read()
    conn.close()

    bob_msg = json.loads(bob_data.decode('utf-8'))

    if peer_rsa_pub:
        if "sig" not in bob_msg:
            raise RuntimeError("Server did not send signature")
        sig_b = base64.b64decode(bob_msg["sig"])
        ok = rsa_verify(peer_rsa_pub, canonical_dh_payload(bob_msg), sig_b)
        if not ok:
            raise RuntimeError("Bad RSA signature from server")
        print("[HTTP DH CLIENT] Server signature OK")

    bob_pub = bob_msg['public_key']
    shared_secret = alice.compute_shared_secret(bob_pub)
    des_key = derive_des_key(shared_secret)

    print(f"[HTTP DH CLIENT] Handshake complete. Derived DES key: {des_key!r}")
    return des_key


# ================= Main TCP functions with DH =================

def run_tcp_server(host: str, port: int, auto_reply: str | None,
                   rsa_priv: Optional[tuple[int, int]],
                   peer_rsa_pub: Optional[tuple[int, int]]):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1)
        print(f"[TCP SERVER] listening on {host}:{port}")
        conn, addr = s.accept()
        with conn:
            print(f"[TCP SERVER] connected by {addr}")

            key = tcp_dh_handshake_server(conn, rsa_priv=rsa_priv, peer_rsa_pub=peer_rsa_pub)

            frame = _recv_framed(conn)
            if not frame:
                print("[TCP SERVER] no data")
                return
            try:
                msg = des_cbc_decrypt(frame, key).decode('utf-8')
                print(f"[TCP SERVER] RECV: {msg!r}")
            except Exception as e:
                print(f"[TCP SERVER] decrypt error: {e}")
                return

            if auto_reply:
                cipher = des_cbc_encrypt(auto_reply.encode('utf-8'), key)
                _send_framed(conn, cipher)
                print(f"[TCP SERVER] SENT REPLY: {auto_reply!r}")


def run_tcp_client(host: str, port: int, message: str,
                   rsa_priv: Optional[tuple[int, int]],
                   peer_rsa_pub: Optional[tuple[int, int]]):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((host, port))

        key = tcp_dh_handshake_client(s, rsa_priv=rsa_priv, peer_rsa_pub=peer_rsa_pub)

        cipher = des_cbc_encrypt(message.encode('utf-8'), key)
        _send_framed(s, cipher)
        print(f"[TCP CLIENT] SENT: {message!r}")

        reply = _recv_framed(s)
        if reply:
            try:
                msg = des_cbc_decrypt(reply, key).decode('utf-8')
                print(f"[TCP CLIENT] RECV REPLY: {msg!r}")
            except Exception as e:
                print(f"[TCP CLIENT] decrypt reply error: {e}")


# ================= Main UDP functions with DH =================

def run_udp_server(host: str, port: int, auto_reply: str | None,
                   rsa_priv: Optional[tuple[int, int]],
                   peer_rsa_pub: Optional[tuple[int, int]]):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, port))
        print(f"[UDP SERVER] listening on {host}:{port}")

        key, client_addr = udp_dh_handshake_server(s, rsa_priv=rsa_priv, peer_rsa_pub=peer_rsa_pub)

        s.settimeout(3.0)
        try:
            data, addr = s.recvfrom(65535)
            iv_ct = base64.b64decode(data)
            msg = des_cbc_decrypt(iv_ct, key).decode('utf-8')
            print(f"[UDP SERVER] RECV from {addr}: {msg!r}")
        except socket.timeout:
            print("[UDP SERVER] timeout waiting for message")
            return
        except Exception as e:
            print(f"[UDP SERVER] error: {e}")
            return

        if auto_reply:
            cipher = des_cbc_encrypt(auto_reply.encode('utf-8'), key)
            token = base64.b64encode(cipher)
            s.sendto(token, client_addr)
            print(f"[UDP SERVER] SENT REPLY to {client_addr}: {auto_reply!r}")


def run_udp_client(host: str, port: int, message: str,
                   rsa_priv: Optional[tuple[int, int]],
                   peer_rsa_pub: Optional[tuple[int, int]]):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        key = udp_dh_handshake_client(s, (host, port), rsa_priv=rsa_priv, peer_rsa_pub=peer_rsa_pub)

        time.sleep(0.1)

        cipher = des_cbc_encrypt(message.encode('utf-8'), key)
        token = base64.b64encode(cipher)
        s.send(token)
        print(f"[UDP CLIENT] SENT to {(host, port)}: {message!r}")

        s.settimeout(3.0)
        try:
            data = s.recv(65535)
            reply_iv_ct = base64.b64decode(data)
            msg = des_cbc_decrypt(reply_iv_ct, key).decode('utf-8')
            print(f"[UDP CLIENT] RECV REPLY from {(host, port)}: {msg!r}")
        except socket.timeout:
            print("[UDP CLIENT] no reply (timeout)")
        except Exception as e:
            print(f"[UDP CLIENT] decrypt reply error: {e}")


# ================= Main HTTP functions with DH =================

from http.server import BaseHTTPRequestHandler, HTTPServer

class HTTPHandler(BaseHTTPRequestHandler):
    server_des_key: str = ""
    server_auto_reply: str | None = None
    rsa_priv: Optional[tuple[int, int]] = None
    peer_rsa_pub: Optional[tuple[int, int]] = None

    def do_POST(self):
        if self.path == '/dh_init':
            self.handle_dh_init()
        elif self.path == '/send':
            self.handle_send()
        else:
            self.send_response(404)
            self.end_headers()

    def handle_dh_init(self):
        """Handle DH key exchange init with optional RSA verification"""
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length)
        alice_msg = json.loads(body.decode('utf-8'))

        if HTTPHandler.peer_rsa_pub:
            if "sig" not in alice_msg:
                self.send_response(400); self.end_headers()
                self.wfile.write(b"missing signature")
                return
            sig_b = base64.b64decode(alice_msg["sig"])
            ok = rsa_verify(HTTPHandler.peer_rsa_pub, canonical_dh_payload(alice_msg), sig_b)
            if not ok:
                self.send_response(400); self.end_headers()
                self.wfile.write(b"bad signature")
                return
            print("[HTTP DH SERVER] Client signature OK")

        bob = DiffieHellman(p=alice_msg['p'], g=alice_msg['g'])
        bob_pub = bob.generate_keys()

        alice_pub = alice_msg['public_key']
        shared_secret = bob.compute_shared_secret(alice_pub)
        des_key = derive_des_key(shared_secret)

        HTTPHandler.server_des_key = des_key

        bob_response = {'p': bob.p, 'g': bob.g, 'public_key': bob_pub}
        if HTTPHandler.rsa_priv:
            sig = rsa_sign(HTTPHandler.rsa_priv, canonical_dh_payload(bob_response))
            bob_response["sig"] = base64.b64encode(sig).decode("utf-8")

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(bob_response).encode('utf-8'))

        print(f"[HTTP DH SERVER] Handshake complete. Derived DES key: {des_key!r}")

    def handle_send(self):
        """Handle encrypted message"""
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length)

        key = HTTPHandler.server_des_key

        if not key:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"handshake not completed")
            return

        try:
            iv_ct = base64.b64decode(body)
            msg = des_cbc_decrypt(iv_ct, key).decode('utf-8')
            print(f"[HTTP SERVER] RECV: {msg!r}")
        except Exception as e:
            print(f"[HTTP SERVER] decrypt error: {e}")
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"bad request")
            return

        reply_plain = HTTPHandler.server_auto_reply or ""
        if reply_plain:
            cipher = des_cbc_encrypt(reply_plain.encode('utf-8'), key)
            token = base64.b64encode(cipher)
        else:
            token = b""

        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(token)

    def log_message(self, fmt, *args):
        return


def run_http_server(host: str, port: int, auto_reply: str | None,
                    rsa_priv: Optional[tuple[int, int]],
                    peer_rsa_pub: Optional[tuple[int, int]]):
    HTTPHandler.server_auto_reply = auto_reply
    HTTPHandler.rsa_priv = rsa_priv
    HTTPHandler.peer_rsa_pub = peer_rsa_pub
    httpd = HTTPServer((host, port), HTTPHandler)
    print(f"[HTTP SERVER] listening on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("[HTTP SERVER] shutting down")
        httpd.server_close()


def run_http_client(host: str, port: int, message: str,
                    rsa_priv: Optional[tuple[int, int]],
                    peer_rsa_pub: Optional[tuple[int, int]]):
    import http.client

    key = http_dh_handshake_client(host, port, rsa_priv=rsa_priv, peer_rsa_pub=peer_rsa_pub)

    time.sleep(0.1)

    cipher = des_cbc_encrypt(message.encode('utf-8'), key)
    token_b64 = base64.b64encode(cipher)

    conn = http.client.HTTPConnection(host, port, timeout=5)
    headers = {"Content-Type": "text/plain"}
    conn.request("POST", "/send", body=token_b64, headers=headers)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()

    print(f"[HTTP CLIENT] SENT: {message!r} -> status {resp.status}")
    if resp.status == 200 and body:
        try:
            reply_iv_ct = base64.b64decode(body)
            msg = des_cbc_decrypt(reply_iv_ct, key).decode('utf-8')
            print(f"[HTTP CLIENT] RECV REPLY: {msg!r}")
        except Exception as e:
            print(f"[HTTP CLIENT] decrypt reply error: {e}")


# ============================================================
#                           CLI
# ============================================================

def parse_args():
    p = argparse.ArgumentParser(description="DES + DH + RSA Signature over TCP/UDP/HTTP")
    p.add_argument('--mode', choices=['server', 'client'], required=True)
    p.add_argument('--proto', choices=['tcp', 'udp', 'http'], required=True)
    p.add_argument('--host', default='127.0.0.1', help='bind/target host')
    p.add_argument('--port', type=int, required=True, help='bind/target port')
    p.add_argument('--message', help='message to send (client mode)')
    p.add_argument('--auto-reply', dest='auto_reply', help='optional one-shot reply (server mode)')

    # RSA related
    p.add_argument('--gen-rsa', action='store_true',
                   help='generate RSA keypair and exit')
    p.add_argument('--rsa-bits', type=int, default=1024,
                   help='RSA key size bits (default 1024)')
    p.add_argument('--rsa-priv', help='path to RSA private key json')
    p.add_argument('--peer-rsa-pub', help='path to peer RSA public key json')
    p.add_argument('--save-priv', default='rsa_private.json', help='output private key path if --gen-rsa')
    p.add_argument('--save-pub', default='rsa_public.json', help='output public key path if --gen-rsa')
    return p.parse_args()


def main():
    a = parse_args()

    if a.gen_rsa:
        pub, priv = rsa_generate_keypair(bits=a.rsa_bits)
        save_rsa_key(a.save_pub, pub, is_private=False)
        save_rsa_key(a.save_priv, priv, is_private=True)
        print(f"[RSA] Public key saved to {a.save_pub}")
        print(f"[RSA] Private key saved to {a.save_priv}")
        return

    rsa_priv = load_rsa_key(a.rsa_priv) if a.rsa_priv else None
    peer_rsa_pub = load_rsa_key(a.peer_rsa_pub) if a.peer_rsa_pub else None

    if a.mode == 'server':
        if a.proto == 'tcp':
            run_tcp_server(a.host, a.port, a.auto_reply, rsa_priv, peer_rsa_pub)
        elif a.proto == 'udp':
            run_udp_server(a.host, a.port, a.auto_reply, rsa_priv, peer_rsa_pub)
        elif a.proto == 'http':
            run_http_server(a.host, a.port, a.auto_reply, rsa_priv, peer_rsa_pub)
    else:
        if not a.message:
            print("[ERR] client mode requires --message")
            sys.exit(1)
        if a.proto == 'tcp':
            run_tcp_client(a.host, a.port, a.message, rsa_priv, peer_rsa_pub)
        elif a.proto == 'udp':
            run_udp_client(a.host, a.port, a.message, rsa_priv, peer_rsa_pub)
        elif a.proto == 'http':
            run_http_client(a.host, a.port, a.message, rsa_priv, peer_rsa_pub)


if __name__ == '__main__':
    main()
