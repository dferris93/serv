import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import quote

from client import ServerCase, digest


MIB = 1 << 20
UPLOADS = "/uploads/"


class Uploads(ServerCase):
    def test_browser_batch_and_filename_in_url(self):
        page = self.request("GET", UPLOADS, 200)[1]
        self.assertIn(b'id="upload-form"', page)
        name = " report 100% #1 "
        parts = [("file", name, b"hello=0Aworld", "Content-Transfer-Encoding: quoted-printable"),
                 ("files", "empty.bin", b"")]
        result = self.multipart(UPLOADS, 201, parts, {"Origin": f"http://127.0.0.1:{self.port}"})
        self.check_results(result, (name, "uploaded"), ("empty.bin", "uploaded"))
        self.assertEqual(self.request("GET", UPLOADS + quote(name), 200)[1], b"hello\nworld")
        self.assertEqual((self.site / "uploads/empty.bin").read_bytes(), b"")
        self.check_results(self.multipart(UPLOADS + "renamed", 201, [("file", "source", b"raw")]),
                           ("renamed", "uploaded"))
        self.assertEqual((self.site / "uploads/renamed").read_bytes(), b"raw")
        self.assertFalse((self.site / "uploads/source").exists())

    def test_partial_batch_and_duplicate_names(self):
        original = self.site / "uploads/original"
        original.write_bytes(b"keep")
        parts = [("files", original.name, b"replacement"), ("files", "new", b"new")]
        self.check_results(self.multipart(UPLOADS, 207, parts), ("original", "error"), ("new", "uploaded"))
        self.assertEqual(original.read_bytes(), b"keep")
        self.assertEqual((self.site / "uploads/new").read_bytes(), b"new")
        parts = [("files", "first", b"first"), ("file", "repeat", b"one"), ("file", "repeat", b"two")]
        self.multipart(UPLOADS, 400, parts)
        for name in ("first", "repeat"):
            self.assertFalse((self.site / "uploads" / name).exists())

    def test_rejected_requests_leave_no_file(self):
        url = UPLOADS + "rejected"
        for headers, code in [
            ({"Origin": "https://another.example"}, 403),
            ({"Content-Encoding": "gzip"}, 415),
            ({"Content-Transfer-Encoding": "base64"}, 415),
            ({"Content-Range": "bytes 0-2/4"}, 400),
            ({"Content-Type": "multipart/form-data"}, 400),
        ]:
            with self.subTest(headers=headers):
                self.request("POST", url, code, b"abc", headers)
                self.assertFalse((self.site / "uploads/rejected").exists())
        for header, status in (("Content-Range: bytes 0-1/3", 400),
                               ("Content-Transfer-Encoding: base64", 415),
                               ("Content-Type: invalid type", 400)):
            parts = [("files", "first-part", b"first"), ("files", "rejected", b"abc", header)]
            self.multipart(UPLOADS, status, parts)
            self.assertFalse((self.site / "uploads/first-part").exists())
            self.assertFalse((self.site / "uploads/rejected").exists())
        self.multipart(url, 400, [("file", "one", b"a"), ("files", "two", b"b")])
        self.multipart(UPLOADS, 400, [("description", "note", b"x")])
        self.multipart(UPLOADS, 400, [("files", "rejected", b"x")], {"If-None-Match": "*"})
        self.request("POST", "/no-such-parent/file", 404, b"x")
        for name in ("blocked.log", ".hidden-upload"):
            self.request("POST", UPLOADS + name, 404, b"x")
            self.assertFalse((self.site / "uploads" / name).exists())
        self.assertFalse((self.site / "uploads/rejected").exists())

    def test_interrupted_upload_stays_unpublished(self):
        url = UPLOADS + "interrupted"

        def interrupted():
            yield b"first part"
            self.request("GET", url, 404)
            raise InterruptedError("client canceled its upload")

        with self.assertRaisesRegex(InterruptedError, "client canceled"):
            self.exchange("POST", url, interrupted())
        # Wait for the server to finish handling the closed connection before checking cleanup.
        log = Path(os.environ["SERV_TEST_LOG"])
        deadline = time.monotonic() + 3
        while f'"POST {url} HTTP/1.1" 400' not in log.read_text():
            self.assertLess(time.monotonic(), deadline, "server did not finish the canceled upload")
            time.sleep(0.02)
        self.assertFalse((self.site / "uploads/interrupted").exists())
        self.request("POST", url, 201, b"retry")
        self.assertEqual((self.site / "uploads/interrupted").read_bytes(), b"retry")

    def test_limit_applies_to_request(self):
        half = b"z" * (MIB // 2)
        url = UPLOADS + "at-limit.bin"
        self.request("POST", url, 201, half * 2)
        self.assertEqual((self.site / "uploads/at-limit.bin").read_bytes(), half * 2)
        for body in (half * 2 + b"!", iter([half, half, b"!"])):  # known length and chunked
            self.request("POST", UPLOADS + "over-limit", 413, body)
            self.assertFalse((self.site / "uploads/over-limit").exists())
        # The two files alone fit. The multipart headers put the request over the limit.
        self.multipart(UPLOADS, 413, [("files", "half-a", half), ("files", "half-b", half)])
        for name in ("half-a", "half-b"):
            self.assertFalse((self.site / "uploads" / name).exists())


class Overwrites(ServerCase):
    def test_versioned_replace_preserves_metadata(self):
        path = self.site / "uploads/versioned"
        url = UPLOADS + path.name
        self.request("POST", url, 201, b"original", {"If-None-Match": "*"})
        path.chmod(0o640)
        initial = path.stat()
        headers, _ = self.request("HEAD", url, 200)
        for conditions in ({"If-None-Match": "*"}, {"If-Match": '"old"'},
                           {"If-Unmodified-Since": "Thu, 01 Jan 1970 00:00:00 GMT"}):
            self.request("POST", url, 412, b"rejected", conditions)
            self.assertEqual(path.read_bytes(), b"original")
        with path.open("ab"):
            self.request("POST", url, 503, b"busy")
        if sys.platform != "linux":
            self.request("POST", url, 503, b"unavailable")
            self.assertEqual(path.read_bytes(), b"original")
            return
        self.request("POST", url, 201, b"updated", {"If-Match": headers["ETag"]})
        self.request("POST", url, 412, b"stale", {"If-Match": headers["ETag"]})
        headers, received = self.request("GET", url, 200)
        self.assertEqual(received, b"updated")
        self.request("POST", url, 201, b"final", {"If-Unmodified-Since": headers["Last-Modified"]})
        final = path.stat()
        self.assertEqual((final.st_uid, final.st_gid, stat.S_IMODE(final.st_mode)),
                         (initial.st_uid, initial.st_gid, 0o640))
        self.assertEqual(path.read_bytes(), b"final")

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("setfacl"), "requires Linux setfacl")
    def test_replace_preserves_posix_acl(self):
        path = self.site / "uploads/acl"
        path.write_bytes(b"original")
        subprocess.run(["setfacl", "-m", f"u:{os.geteuid()}:r--", str(path)], check=True)
        acl = os.getxattr(path, "system.posix_acl_access")
        self.request("POST", UPLOADS + path.name, 201, b"updated")
        self.assertEqual(path.read_bytes(), b"updated")
        self.assertEqual(os.getxattr(path, "system.posix_acl_access"), acl)

    @unittest.skipUnless(sys.platform == "linux", "replacement requires Linux read leases")
    def test_multipart_existing_file_budget(self):
        original = b"a" * (MIB // 2 + 1)
        paths = [self.site / "uploads" / name for name in ("version-a", "version-b")]
        for path in paths:
            path.write_bytes(original)
        parts = [("files", path.name, b"updated") for path in paths]
        self.multipart(UPLOADS, 413, parts)
        for path in paths:
            self.assertEqual(path.read_bytes(), original)
            path.write_bytes(b"old")
        self.multipart(UPLOADS, 201, parts)
        for path in paths:
            self.assertEqual(path.read_bytes(), b"updated")


class Browser(ServerCase):
    def test_live_file_picker_drop_and_redirect(self):
        browser = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
        if not browser:
            self.fail("the integration suite requires Chrome or Chromium on PATH for live browser uploads")
        shutil.copyfile(Path(__file__).with_name("browser.html"), self.site / "browser.html")
        report = self.site / "browser-result.json"
        profile = self.site.parent / "browser-profile"
        with tempfile.TemporaryFile() as diagnostics:
            chrome = subprocess.Popen([
                browser, "--headless", "--no-first-run", "--disable-background-networking",
                f"--user-data-dir={profile}", f"http://127.0.0.1:{self.port}/browser.html",
            ], stdout=diagnostics, stderr=diagnostics, start_new_session=True, env={
                **os.environ, "XDG_CONFIG_HOME": str(profile / "config"), "XDG_CACHE_HOME": str(profile / "cache"),
            })
            try:
                deadline = time.monotonic() + 15
                while not report.exists() and chrome.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not report.exists():
                    diagnostics.seek(0)
                    self.fail("browser upload did not finish: " + diagnostics.read().decode(errors="replace")[-2000:])
            finally:
                chrome.terminate()
                try:
                    chrome.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(chrome.pid, signal.SIGKILL)
                    chrome.wait()
        self.assertEqual(json.loads(report.read_text()), {
            "selected": "2 file(s) selected.", "submitted": "Uploaded 2, failed 0.",
            "dropped": "Uploaded 1, failed 0.", "redirect": "Uploaded 0, failed 1.",
        })
        for name in ("browser #1.txt", "browser 100%.txt"):
            self.assertEqual((self.site / "uploads" / name).read_text(), name)
        self.assertEqual((self.site / "uploads/browser-drop").read_text(), "drop")
        self.assertFalse((self.site / "uploads/redirected").exists())


class Unlimited(ServerCase):
    def test_request_above_default_limit(self):
        block = b"u" * MIB
        size = 100 * MIB + 1
        path = self.site / "uploads/unlimited"
        expected_hash = hashlib.sha256()

        def chunks():
            for _ in range(100):
                expected_hash.update(block)
                yield block
            expected_hash.update(b"!")
            yield b"!"

        self.request("POST", UPLOADS + path.name, 201, chunks(), {"Content-Length": str(size)})
        self.assertEqual(path.stat().st_size, size)
        # A zero request limit still bounds verification of existing files at 100 MiB.
        self.request("POST", UPLOADS + path.name, 413, b"replacement")
        stored_hash = hashlib.sha256()
        with path.open("rb") as stored:
            for chunk in iter(lambda: stored.read(MIB), b""):
                stored_hash.update(chunk)
        self.assertEqual(stored_hash.digest(), expected_hash.digest())


class Drop(ServerCase):
    def test_write_only_batch_and_scope(self):
        directory = self.site / "drop"
        (directory / "nested").mkdir()
        (directory / "index.html").write_text("drop fixture index")
        _, page = self.request("GET", "/drop/", 200)
        self.assertIn(b'id="upload-form"', page)
        self.assertNotIn(b"drop fixture index", page)
        self.assertNotIn(b"nested", page)
        self.request("POST", "/uploads/outside-drop", 405, b"plain")
        self.assertFalse((self.site / "uploads/outside-drop").exists())
        self.request("POST", "/drop/conditional", 400, b"x", {"If-None-Match": "*"})
        parts = [("file", "note", b"first note"), ("file", "note", b"second note")]
        names = ["note_" + digest(part[2]) for part in parts]
        result = self.multipart("/drop/nested/", 201, parts)
        self.check_results(result, *((name, "uploaded") for name in names))
        for name, part in zip(names, parts):
            self.assertEqual((directory / "nested" / name).read_bytes(), part[2])
            self.request("HEAD", "/drop/nested/" + name, 404)
        self.request("POST", "/drop/again", 400, b"first note")
        self.assertFalse((directory / ("again_" + digest(b"first note"))).exists())

    def test_duplicate_budget_and_retry_only_unpublished_file(self):
        scope = self.site / "drop"
        large = b"x" * (3 * MIB)
        (scope / "candidate-a").write_bytes(large + b"a")
        (scope / "candidate-b").write_bytes(large + b"b")
        data = large + b"c"
        small = b"already published"
        parts = [("files", "small", small), ("files", "large", data)]
        small_name = "small_" + digest(small)
        large_name = "large_" + digest(data)
        response = self.multipart("/drop/", 207, parts)
        self.check_results(response, (small_name, "uploaded"), ("large", "error"))
        self.assertEqual(response[0]["Retry-After"], "1")
        self.assertEqual((scope / small_name).read_bytes(), small)
        self.assertFalse((scope / large_name).exists())
        self.check_results(self.request("POST", "/drop/large", 201, data), (large_name, "uploaded"))
        self.assertEqual((scope / large_name).read_bytes(), data)

    def test_retry_during_directory_lock(self):
        import fcntl

        fd = os.open(self.site / "drop", os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            headers, _ = self.request("POST", "/drop/retry", 503, b"retry me")
            self.assertEqual(headers["Retry-After"], "1")
        finally:
            os.close(fd)
        name = "retry_" + digest(b"retry me")
        self.assertFalse((self.site / "drop" / name).exists())
        self.check_results(self.request("POST", "/drop/retry", 201, b"retry me"), (name, "uploaded"))


if __name__ == "__main__":
    unittest.main()
