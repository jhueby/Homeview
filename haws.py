"""A few read-only commands over Home Assistant's websocket: the area, floor and entity lists aren't on its REST API."""
from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import struct
import urllib.parse


def call(url: str, token: str, messages: list[dict]) -> list:
    u = urllib.parse.urlparse(url)
    sock = socket.create_connection((u.hostname, u.port or (443 if u.scheme == "https" else 80)), timeout=15)
    if u.scheme == "https":
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /api/websocket HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += sock.recv(4096)
    buf = buf.split(b"\r\n\r\n", 1)[1]

    def read(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed")
            buf += chunk
        out, buf = buf[:n], buf[n:]
        return out

    def recv():
        data = b""
        while True:
            b1, b2 = read(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", read(8))[0]
            data += read(n)
            if b1 & 0x80:
                return json.loads(data.decode())

    def send(obj):
        p = json.dumps(obj).encode()
        mask = os.urandom(4)
        hdr = bytes([0x81])
        hdr += bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p))
        sock.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(p)))

    try:
        recv()
        send({"type": "auth", "access_token": token})
        if recv().get("type") != "auth_ok":
            raise PermissionError("Home Assistant rejected the token")
        out = []
        for i, m in enumerate(messages, 1):
            send({"id": i, **m})
            while True:
                r = recv()
                if r.get("id") == i:
                    out.append(r.get("result"))
                    break
        return out
    finally:
        sock.close()
