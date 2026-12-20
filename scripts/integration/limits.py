"""Check per-IP limits against real, independent client connections."""

import concurrent.futures
import http.client
import socket
import time
import unittest

from client import ServerCase


class Limits(ServerCase):
    def test_connections_including_idle(self):
        # One idle keep-alive and one incomplete request occupy both slots.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        self.addCleanup(conn.close)
        conn.request("GET", "/hello.txt", headers={"X-Forwarded-For": "192.0.2.1"})
        self.assertEqual(conn.getresponse().read(), b"hello\n")
        self.assertIsNotNone(conn.sock)
        address = ("127.0.0.1", self.port)
        with socket.create_connection(address, timeout=3) as pending:
            pending.sendall(b"GET / HTTP/1.1\r\n")
            with socket.create_connection(address, timeout=3) as extra:
                try:
                    extra.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.2\r\n\r\n")
                    self.assertEqual(extra.recv(1), b"")
                except (ConnectionResetError, BrokenPipeError):
                    pass

        # Wait for the server to process the close, keeping the first slot.
        deadline = time.monotonic() + 3
        while True:
            try:
                self.request("GET", "/hello.txt", 200)
                break
            except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
                if time.monotonic() >= deadline:
                    self.fail("connection slot was never released")
                time.sleep(0.01)

    def test_shared_upload_download(self):
        data = bytes(range(256)) * 128
        source = self.site / "paced.txt"
        target = self.site / "uploads/paced"
        self.addCleanup(source.unlink, missing_ok=True)
        self.addCleanup(target.unlink, missing_ok=True)
        source.write_bytes(data)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
            start = time.monotonic()
            upload = workers.submit(self.request, "POST", "/uploads/paced", 201, data,
                                    {"X-Forwarded-For": "192.0.2.1"})
            download = workers.submit(self.request, "GET", "/paced.txt", 200, None,
                                      {"X-Forwarded-For": "192.0.2.2"})
            upload.result()
            self.assertEqual(download.result()[1], data)
            # A combined 64 KiB at 65536 B/s takes one second. Giving
            # each direction, XFF or connection a budget takes only half.
            self.assertGreaterEqual(time.monotonic() - start, 0.95)
        self.assertEqual(target.read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
