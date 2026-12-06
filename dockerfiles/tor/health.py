"""Check Tor bootstrap through its private, cookie-authenticated control port."""
import os
import socket

os.setgroups([])
os.setgid(65532)
os.setuid(65532)
with open("/var/lib/awe-tor/control_auth_cookie", "rb") as source:
    cookie = source.read().hex()
with socket.create_connection(("127.0.0.1", 9051), timeout=2) as connection:
    connection.sendall(f"AUTHENTICATE {cookie}\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n".encode())
    result = b""
    while chunk := connection.recv(4096):
        result += chunk
    if b"PROGRESS=100" not in result:
        raise SystemExit(1)
