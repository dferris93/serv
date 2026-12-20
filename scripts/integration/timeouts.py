"""Live checks with -upload -transfertimeout 500ms."""

import http.client
import socket
import sys
import time
import unittest

from client import ServerCase


class Timeouts(ServerCase):
    def test_active_download(self):
        # Restrict the TCP window so the whole file cannot be queued before
        # the first deadline. Keep draining it for more than two deadlines.
        path = self.site / "slow-download"
        self.addCleanup(path.unlink, missing_ok=True)
        block = bytes(range(256)) * 512
        path.write_bytes(block * 128)
        with socket.socket() as sock:
            sock.settimeout(5)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, len(block))
            sock.connect(("127.0.0.1", self.port))
            sock.sendall(b"GET /slow-download HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                self.assertEqual(response.status, 200)
                for _ in range(128):
                    self.assertEqual(response.read(len(block)), block)
                    time.sleep(0.01)
                self.assertEqual(response.read(), b"")

    def test_active_upload(self):
        data = b"one byte at a time"
        path = self.site / "uploads/slow"
        self.addCleanup(path.unlink, missing_ok=True)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/uploads/slow")
        conn.putheader("Content-Length", len(data))
        conn.endheaders()
        for byte in data:
            conn.send(bytes([byte]))
            time.sleep(0.05)
        self.assertEqual(conn.getresponse().status, 201)
        self.assertEqual(path.read_bytes(), data)

    def test_unfinished_body(self):
        # A failed auth check also needs a deadline on net/http's implicit drain.
        for target in ("/uploads/stalled", "/protected/secret.txt"):
            with self.subTest(target=target), socket.create_connection(("127.0.0.1", self.port), 4) as sock:
                sock.sendall(f"POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\nx".encode())
                response = b""
                try:
                    while data := sock.recv(4096):
                        response += data
                except ConnectionResetError:
                    pass
                self.assertFalse(response.startswith(b"HTTP/1.1 2"), response)
        self.assertFalse((self.site / "uploads/stalled").exists())
        self.assertEqual(list((self.site / "uploads").glob(".serv-upload-*")), [])

    def test_stalled_download(self):
        # A write timeout must not consume a one-time file.
        url = "/otd/timeout-download" if sys.platform == "linux" else "/timeout-download"
        path = self.site / url[1:]
        self.addCleanup(path.unlink, missing_ok=True)
        with path.open("wb") as f:
            f.truncate(16 << 20)
        with socket.socket() as sock:
            sock.settimeout(5)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            sock.connect(("127.0.0.1", self.port))
            sock.sendall(f"GET {url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
            first = sock.recv(4096)
            self.assertTrue(first.startswith(b"HTTP/1.1 200"), first[:128])
            time.sleep(1)
            total = len(first)
            try:
                while data := sock.recv(65536):
                    total += len(data)
            except ConnectionResetError:
                pass
            self.assertLess(total, path.stat().st_size)
        self.assertEqual(self.request("GET", url, 206, headers={"Range": "bytes=0-3"})[1], bytes(4))


if __name__ == "__main__":
    unittest.main()
