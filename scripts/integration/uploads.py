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
    def test_allowed_hosts_for_reads_and_uploads(self):
        url = UPLOADS + "proxied.txt"
        bad = {"Host": "unknown.example", "X-Forwarded-Host": "files.example", "Forwarded": "host=files.example"}
        self.request("POST", url, 421, b"denied", bad)
        self.assertFalse((self.site / "uploads/proxied.txt").exists())
        self.request("POST", url, 201, b"proxied", {"Host": "files.example:8443", "Origin": "https://files.example:8443"})
        for host in ("files.example", "ALIAS.EXAMPLE.", "localhost", f"127.0.0.1:{self.port}"):
            self.assertEqual(self.request("GET", url, 200, headers={"Host": host})[1], b"proxied")
        self.request("HEAD", url, 421, headers=bad)
        headers, body = self.request("GET", url, 421, headers=bad)
        self.assertNotIn(b"proxied", body)
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_existing_file_needs_overwrite(self):
        url = UPLOADS + "keep.txt"
        self.request("POST", url, 201, b"first")
        self.check_results(self.request("POST", url, 400, b"second"), ("keep.txt", "error"))
        self.request("POST", url, 412, b"second", {"If-None-Match": "*"})
        self.assertEqual(self.request("GET", url, 200)[1], b"first")

    def test_raw_filename_and_empty_file(self):
        page = self.request("GET", UPLOADS, 200)[1]
        self.assertIn(b'id="upload-form"', page)
        origin = {"Origin": f"http://127.0.0.1:{self.port}"}
        for name, content in ((" report 100% #1 ", b"hello\nworld"), ("empty.bin", b"")):
            url = UPLOADS + quote(name)
            self.check_results(self.request("POST", url, 201, content, origin), (name, "uploaded"))
            self.assertEqual(self.request("GET", url, 200)[1], content)
            self.assertEqual((self.site / "uploads" / name).stat().st_nlink, 1)

    def test_multipart_rejected_on_directory_and_filename(self):
        original = self.site / "uploads/original"
        original.write_bytes(b"keep")
        form = (b'--boundary\r\nContent-Disposition: form-data; name="file"; filename="first"\r\n'
                b'\r\nfirst part\r\n--boundary--\r\n')
        headers = {"Content-Type": "multipart/form-data; boundary=boundary"}
        for url in (UPLOADS, UPLOADS + "original", UPLOADS + "new"):
            self.request("POST", url, 415, form, headers)
        self.assertEqual(original.read_bytes(), b"keep")
        self.assertFalse((self.site / "uploads/new").exists())
        self.assertFalse((self.site / "uploads/first").exists())
        self.request("POST", UPLOADS, 400, b"missing filename")

    def test_progress_counts_received_bytes_before_publication(self):
        url = UPLOADS + "progress.bin"
        token = {"Serv-Upload-ID": "0123456789abcdef" * 2}
        chunk = b"x" * 65536

        def chunks():
            yield chunk
            deadline = time.monotonic() + 5
            while True:
                status, fields, _ = self.exchange("HEAD", url, headers=token)
                if status == 204 and int(fields["Serv-Upload-Received"]) == len(chunk):
                    break
                self.assertLess(time.monotonic(), deadline, "no intermediate progress")
                time.sleep(0.02)
            self.assertEqual(fields["Cache-Control"], "no-store")
            self.assertEqual(fields["Serv-Upload-Active"], "1")
            self.request("HEAD", url, 404, headers={"Serv-Upload-ID": "0" * 32})
            self.request("HEAD", url + "-other", 404, headers=token)
            self.request("POST", url, 409, b"collision", token)
            self.assertFalse((self.site / "uploads/progress.bin").exists())
            yield chunk

        self.request("POST", url, 201, chunks(), token)
        self.assertEqual((self.site / "uploads/progress.bin").read_bytes(), chunk * 2)
        self.request("HEAD", url, 404, headers=token)
        self.request("HEAD", url, 200)

    def test_rejected_requests_leave_no_file(self):
        url = UPLOADS + "rejected"
        for headers, code in [
            ({"Origin": "https://another.example"}, 403),
            ({"Sec-Fetch-Site": "cross-site"}, 403),
            ({"Content-Type": "invalid;"}, 400),
            ({"Content-Type": "text/plain", "content-type": "application/json"}, 400),
            ({"Serv-Upload-ID": "short"}, 400),
            ({"Serv-Upload-ID": "a" * 32, "serv-upload-id": "b" * 32}, 400),
            ({"If-Match": "invalid"}, 400),
            ({"Content-Encoding": "gzip"}, 415),
            ({"Content-Transfer-Encoding": "base64"}, 415),
            ({"Content-Range": "bytes 0-2/4"}, 400),
            ({"Content-Type": "multipart/form-data"}, 415),
        ]:
            with self.subTest(headers=headers):
                self.request("POST", url, code, b"abc", headers)
                self.assertFalse((self.site / "uploads/rejected").exists())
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


class Overwrites(ServerCase):
    def test_ambiguous_preconditions_and_verification_limit(self):
        name = "conditional"
        url = UPLOADS + name
        path = self.site / "uploads" / name
        self.request("POST", url, 412, b"missing", {"If-Match": "*"})
        self.assertFalse(path.exists())
        original = b"unchanged"
        path.write_bytes(original)
        date = self.request("HEAD", url, 200)[0]["Last-Modified"]
        self.request("POST", url, 400, b"x", {"If-Unmodified-Since": date, "if-unmodified-since": date})
        self.assertEqual(path.read_bytes(), original)
        path.write_bytes(b"x" * (MIB + 1))
        self.request("POST", url, 413, b"small")
        self.assertEqual(path.read_bytes(), b"x" * (MIB + 1))

    @unittest.skipUnless(sys.platform == "linux", "replacement requires a Linux read lease")
    def test_resumed_overwrite_rechecks_destination(self):
        path = self.site / "uploads/version-change"
        url = UPLOADS + path.name
        path.write_bytes(b"original")
        tag = self.request("HEAD", url, 200)[0]["ETag"]
        token = {"Serv-Upload-ID": os.urandom(16).hex(), "If-Match": tag}
        self.request("POST", url, 204, b"abc", {**token, "Content-Range": "bytes 0-2/6"})
        self.assertEqual(path.read_bytes(), b"original")
        self.request("POST", url, 201, b"concurrent replacement", {"If-Match": tag})
        self.request("POST", url, 412, b"def", {**token, "Content-Range": "bytes 3-5/6"})
        self.assertEqual(path.read_bytes(), b"concurrent replacement")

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
        self.assertEqual(final.st_nlink, 1)
        self.assertEqual(list(path.parent.glob(".serv-upload-*")), [])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("setfacl"), "requires Linux setfacl")
    def test_replace_preserves_posix_acl(self):
        path = self.site / "uploads/acl"
        path.write_bytes(b"original")
        subprocess.run(["setfacl", "-m", f"u:{os.geteuid()}:r--", str(path)], check=True)
        acl = os.getxattr(path, "system.posix_acl_access")
        self.request("POST", UPLOADS + path.name, 201, b"updated")
        self.assertEqual(path.read_bytes(), b"updated")
        self.assertEqual(os.getxattr(path, "system.posix_acl_access"), acl)


class Resumable(ServerCase):
    def test_retry_incomplete_chunk_with_bound_preconditions(self):
        url = UPLOADS + "retry-chunk"
        token = {"Serv-Upload-ID": os.urandom(16).hex()}
        first = {**token, "If-None-Match": "*", "Content-Range": "bytes 0-2/6"}
        last = {**first, "Content-Range": "bytes 3-5/6"}
        self.request("POST", url, 400, b"abc", {"Content-Range": first["Content-Range"]})
        self.request("POST", url, 400, b"a", first)
        self.request("POST", url, 204, b"abc", first)
        self.request("POST", url, 409, b"abc", first)
        self.request("POST", url, 409, b"def", {**last, "Content-Range": "bytes 3-5/7"})
        self.request("POST", url, 409, b"def", {**token, "Content-Range": last["Content-Range"]})
        self.request("POST", url, 409, b"entire file", token)
        self.request("HEAD", url, 404, headers={**token, "Host": "other.example"})
        self.request("HEAD", url + "-other", 404, headers=token)
        # A chunked body has no declared length. A partial write or an extra
        # byte must roll back to the previously acknowledged offset.
        for chunk in (b"X", b"WXYZ"):
            self.request("POST", url, 400, iter([chunk]), last)
            fields, _ = self.request("HEAD", url, 204, headers=token)
            self.assertEqual(fields["Serv-Upload-Offset"], "3")
            self.assertEqual(fields["Serv-Upload-Received"], "3")
            self.assertNotIn("Serv-Upload-Active", fields)
            self.request("GET", url, 404)
        self.request("POST", url, 201, b"def", last)
        self.assertEqual(self.request("GET", url, 200)[1], b"abcdef")
        self.request("HEAD", url, 404, headers=token)

    def test_ordered_chunks(self):
        url = UPLOADS + "resumed"
        path = self.site / "uploads/resumed"
        token = {"Serv-Upload-ID": os.urandom(16).hex()}
        self.request("POST", url, 413, b"abc", {**token, "Content-Range": "bytes 0-2/9437185"})
        headers, _ = self.request("POST", url, 204, b"abc", {**token, "Content-Range": "bytes 0-2/6"})
        self.assertEqual(headers["Serv-Upload-Offset"], "3")
        self.assertFalse(path.exists())
        self.request("GET", url, 404)
        self.request("POST", url, 409, b"ef", {**token, "Content-Range": "bytes 4-5/6"})
        self.request("HEAD", url, 404, headers={"Serv-Upload-ID": "0" * 32})
        headers, _ = self.request("HEAD", url, 204, headers=token)
        self.assertEqual(headers["Serv-Upload-Offset"], "3")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.request("POST", url, 201, b"def", {**token, "Content-Range": "bytes 3-5/6"})
        self.assertEqual(path.read_bytes(), b"abcdef")
        self.request("HEAD", url, 404, headers=token)

    def test_write_only(self):
        for filename, code in [("resumed.txt", 201), ("copy.txt", 400)]:
            url = "/drop/" + filename
            token = {"Serv-Upload-ID": os.urandom(16).hex()}
            self.request("POST", url, 204, b"partial ", {**token, "Content-Range": "bytes 0-7/12"})
            self.request("POST", url, code, b"drop", {**token, "Content-Range": "bytes 8-11/12"})
        stored = "resumed_" + digest(b"partial drop") + ".txt"
        self.assertEqual((self.site / "drop" / stored).read_bytes(), b"partial drop")
        self.request("GET", "/drop/" + stored, 404)


# Keep Host, path and token constant across different listening ports.
RESTART = {"Host": "upload.example", "Serv-Upload-ID": "a" * 32}


class BeforeRestart(ServerCase):
    def test_capacity_and_reuse(self):
        def url(i):
            return f"/uploads/session-{i}"

        first = {**RESTART, "Content-Range": "bytes 0-0/2"}
        last = {**RESTART, "Content-Range": "bytes 1-1/2"}
        # Negative limits select the 100 MiB default even for small chunks.
        self.request("POST", url(0), 413, b"a", {**first, "Content-Range": f"bytes 0-0/{100 * MIB + 1}"})
        for i in range(8):
            self.request("POST", url(i), 204, b"a", first)
        fields, _ = self.request("POST", url(8), 503, b"a", first)
        self.assertIn("Retry-After", fields)
        self.request("POST", url(8) + "?serv-link=fake", 503, b"a",
                     {**first, "Host": "localhost", "Authorization": "Basic dTpw", "X-Forwarded-For": "192.0.2.1"})
        self.request("POST", url(1), 201, b"b", last)
        self.request("POST", url(8), 204, b"a", first)
        self.request("HEAD", url(0), 204, headers=RESTART)
        self.assertEqual([p.name for p in (self.site / "uploads").glob("session-*")], ["session-1"])


class AfterRestart(ServerCase):
    def test_partial_files_do_not_survive_restart(self):
        url = "/uploads/session-0"
        self.request("HEAD", url, 404, headers=RESTART)
        self.request("POST", url, 409, b"b", {**RESTART, "Content-Range": "bytes 1-1/2"})
        self.request("GET", url, 404)
        self.assertEqual(self.request("GET", "/uploads/session-1", 200)[1], b"ab")
        self.request("POST", url, 201, b"new", RESTART)
        self.assertEqual(self.request("GET", url, 200)[1], b"new")


class BrowserCase(ServerCase):
    def run_browser(self, scenario):
        browser = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
        if not browser:
            self.fail("the integration suite requires Chrome or Chromium on PATH for live browser uploads")
        shutil.copyfile(Path(__file__).with_name("browser.html"), self.site / "browser.html")
        report = self.site / "browser-result.json"
        self.assertFalse(report.exists())
        self.addCleanup(report.unlink, missing_ok=True)
        profile = self.site.parent / ("browser-profile-" + scenario)
        with tempfile.TemporaryFile() as diagnostics:
            chrome = subprocess.Popen([
                browser, "--headless", "--no-first-run", "--disable-background-networking",
                f"--user-data-dir={profile}", f"http://127.0.0.1:{self.port}/browser.html?{scenario}",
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
        return json.loads(report.read_text())


class Browser(BrowserCase):
    def test_live_file_picker_drop_and_redirect(self):
        self.check_form_headers(self.request("GET", UPLOADS, 200)[0])
        self.assertEqual(self.run_browser("ordinary"), {
            "selected": "2 file(s) selected.", "submitted": "Uploaded 2, failed 0.",
            "dropped": "Uploaded 1, failed 0.", "progressStarted": True, "progressFinished": True,
            "resumed": "Uploaded 1, failed 0.", "chunks": ["bytes 0-4194303/4194305", "bytes 4194304-4194304/4194305",
                                                        "bytes 4194304-4194304/4194305"],
            "redirect": "Uploaded 0, failed 0, unconfirmed 1.",
            "writeOnly": "Uploaded 1, failed 0.",
        })
        for name in ("browser #1.txt", "browser 100%.txt"):
            self.assertEqual((self.site / "uploads" / name).read_text(), name)
        self.assertEqual((self.site / "uploads/browser-drop").read_text(), "drop")
        self.assertEqual((self.site / "uploads/browser-resume").read_bytes(), bytes(4 * MIB) + b"!")
        self.assertFalse((self.site / "uploads/redirected").exists())
        stored = self.site / "drop" / ("browser_" + digest(b"submission") + ".txt")
        self.assertEqual(stored.read_bytes(), b"submission")
        self.request("GET", "/drop/" + stored.name, 404)


class BrowserOverwrite(BrowserCase):
    @unittest.skipUnless(sys.platform == "linux", "replacement requires a Linux read lease")
    def test_single_file_replacement(self):
        path = self.site / "uploads/browser-replace"
        path.write_bytes(b"original")
        self.assertEqual(self.run_browser("overwrite"), {
            "multiple": False, "rejected": "Upload one file at a time when overwrites are enabled.",
            "replaced": "Uploaded 1, failed 0.",
        })
        self.assertEqual(path.read_bytes(), b"replacement")
        self.assertFalse((self.site / "uploads/browser-extra").exists())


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
    def test_write_only_uploads_and_scope(self):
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
        for content in (b"first note", b"second note"):
            name = "note_" + digest(content)
            result = self.request("POST", "/drop/nested/note", 201, content)
            self.check_results(result, (name, "uploaded"))
            self.assertEqual((directory / "nested" / name).read_bytes(), content)
            self.request("HEAD", "/drop/nested/" + name, 404)
        self.request("POST", "/drop/again", 400, b"first note")
        self.assertFalse((directory / ("again_" + digest(b"first note"))).exists())

    def test_duplicate_budget_and_retry(self):
        scope = self.site / "drop"
        large = b"x" * (3 * MIB)
        (scope / "candidate-a").write_bytes(large + b"a")
        (scope / "candidate-b").write_bytes(large + b"b")
        data = large + b"c"
        large_name = "large_" + digest(data)
        response = self.request("POST", "/drop/large", 503, data)
        self.check_results(response, ("large", "error"))
        self.assertEqual(response[0]["Retry-After"], "1")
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
