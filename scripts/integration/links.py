"""Exercise offline issuance and the matching signed-only listener."""

import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from client import ServerCase, digest


class SignedLinks(ServerCase):
    def issue(self, kind, path, ttl="1m"):
        origin = f"http://127.0.0.1:{self.port}"
        result = subprocess.check_output([
            os.environ["SERV_TEST_BIN"], "-linkkey", self.site / "link.key",
            "-linkttl", ttl, f"-{kind}link", origin + path,
        ], text=True, timeout=4).strip()
        self.assertTrue(result.startswith(origin + path + "?serv-link="))
        return result[len(origin):]

    def check(self, method, link, expected, body=None, headers=None):
        # Keep tokens out of failure diagnostics too.
        status, fields, data = self.exchange(method, link, body, headers)
        self.assertEqual(status, expected, f"{method} {link.partition('?')[0]}")
        self.assertEqual(fields.get("Cache-Control"), "no-store")
        self.assertEqual(fields.get("Referrer-Policy"), "no-referrer")
        return data

    def test_signed_download_and_expiry(self):
        (self.site / "report file").write_bytes(b"report")
        link = self.issue("download", "/report%20file")
        self.assertEqual(self.check("GET", link, 200), b"report")
        self.assertEqual(self.check("GET", link, 206, headers={"Range": "bytes=2-"}), b"port")
        self.check("GET", link.partition("?")[0], 403)
        self.check("GET", link + "&extra", 403)
        self.check("GET", link, 403, headers={"Host": "other.example"})
        self.check("POST", link, 403, b"change")
        expired = self.issue("download", "/report%20file", "10ms")
        time.sleep(0.05)
        self.check("GET", expired, 403)
        (self.site / "blocked").write_bytes(b"filtered")
        for path in ("/blocked", "/link.key"):
            self.check("GET", self.issue("download", path), 404)
            self.check("POST", self.issue("upload", path), 404, b"change")
        log = Path(os.environ["SERV_TEST_LOG"]).read_text()
        self.assertIn("GET /report%20file HTTP", log)
        self.assertFalse("?" in log, "signed query leaked into log")

    def test_signed_drop_and_progress(self):
        link = self.issue("upload", "/drop/reply.txt")
        page = self.check("GET", link, 200, headers={"Accept": "text/html"})
        self.assertIn(b"Upload as reply.txt", page)
        self.assertNotIn(b"serv-link=", page)
        self.check("GET", link, 403)
        self.check("HEAD", link, 403)
        progress = {"Serv-Upload-ID": os.urandom(16).hex()}
        self.check("POST", link, 204, b"abc", {**progress, "Content-Range": "bytes 0-2/6"})
        self.check("HEAD", link, 204, headers=progress)
        self.check("HEAD", self.issue("upload", "/drop/reply.txt"), 404, headers=progress)
        self.check("POST", link, 201, b"def", {**progress, "Content-Range": "bytes 3-5/6"})
        path = "/drop/reply_" + digest(b"abcdef") + ".txt"
        self.assertEqual((self.site / path[1:]).read_bytes(), b"abcdef")
        self.check("GET", self.issue("download", path), 404)

    def test_signed_one_time_download(self):
        path = self.site / "once/data"
        path.write_bytes(b"one-time")
        link = self.issue("download", "/once/data")
        self.check("HEAD", link, 200)
        self.assertTrue(path.exists())
        if sys.platform == "linux":
            self.assertEqual(self.check("GET", link, 200), b"one-time")
            deadline = time.monotonic() + 3
            while path.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertFalse(path.exists())
            self.check("GET", link, 404)


if __name__ == "__main__":
    unittest.main()
