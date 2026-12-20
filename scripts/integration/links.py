"""Exercise offline issuance and the matching signed-only listener."""

import base64
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from client import ServerCase, digest


class LinkCase(ServerCase):
    def issue(self, kind, path, ttl="1m", *, origin=None):
        origin = origin or f"http://127.0.0.1:{self.port}"
        result = subprocess.check_output([
            os.environ["SERV_TEST_BIN"], "-linkkey", self.site / "link.key",
            "-linkttl", ttl, f"-{kind}link", origin + path,
        ], text=True, timeout=4).strip()
        self.assertTrue(result.startswith(origin + path + "?serv-link="))
        if record := os.environ.get("SERV_TEST_FLAGS"):
            with open(record, "a") as out:
                print("-linkttl", f"-{kind}link", sep="\n", file=out)
        return result[len(origin):]

    def check(self, method, link, expected, body=None, headers=None):
        # Keep tokens out of failure diagnostics too.
        status, fields, data = self.exchange(method, link, body, headers)
        self.assertEqual(status, expected, f"{method} {link.partition('?')[0]}")
        self.assertEqual(fields.get("Cache-Control"), "no-store")
        self.assertEqual(fields.get("Referrer-Policy"), "no-referrer")
        if method == "GET" and expected == 200 and "serv-link=upload." in link:
            self.check_form_headers(fields)
        if method in ("GET", "HEAD") and expected in (200, 206) and "serv-link=download." in link:
            self.assertEqual(fields.get("Content-Disposition"), "attachment")
            self.assertNotIn("Content-Encoding", fields)
        return data


class SignedLinks(LinkCase):
    def test_proxy_must_preserve_signed_host_and_port(self):
        (self.site / "proxy-file").write_bytes(b"report")
        link = self.issue("download", "/proxy-file", origin="https://public.example:8443")
        self.assertEqual(self.check("GET", link, 200, headers={"Host": "public.example:8443"}), b"report")
        self.check("GET", link, 403, headers={"Host": "public.example"})
        self.check("GET", link, 403, headers={"X-Forwarded-Host": "public.example:8443"})

    def test_signed_download_and_expiry(self):
        (self.site / "report file").write_bytes(b"report")
        link = self.issue("download", "/report%20file")
        self.assertEqual(self.check("GET", link, 200), b"report")
        self.check("HEAD", link, 200, headers={"Accept-Encoding": "gzip"})
        self.assertEqual(self.check("GET", link, 206, headers={"Range": "bytes=2-"}), b"port")
        self.check("GET", link.replace("/report", "/%72eport"), 403)
        self.check("GET", link.replace("/report", "/another"), 403)
        self.check("GET", link, 403, headers={"Host": "127.0.0.1:1234"})
        self.check("HEAD", link, 403, headers={"Serv-Upload-ID": os.urandom(16).hex()})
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

    def test_regular_upload_keeps_name_and_existing_policy(self):
        path = self.site / "fixed name.txt"
        link = self.issue("upload", "/fixed%20name.txt")
        self.check("POST", link, 403, b"cross-origin", {"Origin": "https://other.example"})
        self.assertFalse(path.exists())
        result = self.check("POST", link, 201, b"regular upload")
        self.assertIn(b'"name":"fixed name.txt"', result)
        self.check("POST", link, 400, b"replacement")
        self.assertEqual(path.read_bytes(), b"regular upload")
        self.check("GET", link, 403)
        for name in ("/drop", "/redirect"):
            self.check("GET", self.issue("download", name), 404)
            self.check("GET", self.issue("upload", name), 404, headers={"Accept": "text/html"})
        self.check("POST", self.issue("upload", "/redirect"), 404, b"redirected")
        self.assertFalse((self.site / "redirect").exists())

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
        self.check("POST", self.issue("upload", "/drop/reply.txt"), 409, b"xyz",
                   {**progress, "Content-Range": "bytes 3-5/6"})
        self.check("POST", link, 201, b"def", {**progress, "Content-Range": "bytes 3-5/6"})
        link_id = digest(link.partition("?")[2].encode())[:32]
        path = f"/drop/reply_{link_id}_{digest(b'abcdef')}.txt"
        self.assertEqual((self.site / path[1:]).read_bytes(), b"abcdef")
        self.check("GET", self.issue("download", path), 404)
        self.check("POST", link, 400, b"abcdef")

    def test_signed_drop_duplicates_are_local_to_one_link(self):
        data = b"confidential submission"
        names = set()
        for stem in ("answer", "other", "answer"):
            link = self.issue("upload", f"/drop/{stem}.txt")
            link_id = digest(link.partition("?")[2].encode())[:32]
            name = f"{stem}_{link_id}_{digest(data)}.txt"
            result = self.check("POST", link, 201, data)
            self.assertIn(f'"name":"{name}"'.encode(), result)
            self.assertNotIn(b"serv-link=", result)
            self.assertNotIn(name, names)
            names.add(name)
            self.check("POST", link, 400, data)
            self.assertEqual((self.site / "drop" / name).read_bytes(), data)

    def test_signed_resume_capacity(self):
        link = self.issue("upload", "/reserved")
        other = self.issue("upload", "/reserved")
        for i in range(9):
            headers = {"Serv-Upload-ID": f"{i:032x}", "Content-Range": "bytes 0-0/2"}
            self.check("POST", link, 204 if i < 8 else 503, b"a", headers)
        self.check("POST", other, 204, b"b", headers)
        self.check("POST", other, 201, b"c", {**headers, "Content-Range": "bytes 1-1/2"})
        self.assertEqual((self.site / "reserved").read_bytes(), b"bc")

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


class SignedReadOnly(LinkCase):
    def test_signature_still_requires_auth_and_write_permission(self):
        path = self.site / "read-only.txt"
        path.write_bytes(b"private")
        auth = {"Authorization": "Basic " + base64.b64encode(b"reader:fixture").decode()}
        link = self.issue("download", "/read-only.txt")
        self.check("GET", link, 401)
        self.assertEqual(self.check("GET", link, 200, headers=auth), b"private")
        write = self.issue("upload", "/read-only.txt")
        self.check("GET", write, 405, headers={**auth, "Accept": "text/html"})
        self.check("POST", write, 405, b"replacement", auth)
        self.assertEqual(path.read_bytes(), b"private")


if __name__ == "__main__":
    unittest.main()
