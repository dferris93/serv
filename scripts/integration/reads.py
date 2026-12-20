import base64
import gzip
import os
from pathlib import Path
import re
from html.parser import HTMLParser
import sys
import time
import unittest

from client import ServerCase, digest


class Links(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.hrefs = []
        self.feed(html.decode())

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.append(dict(attrs)["href"])


class Compression(ServerCase):
    def test_identity_and_unacceptable_encodings(self):
        raw = b"hello\n"
        encoded = {"Accept-Encoding": "gzip, zstd"}
        for extra in ({"Cache-Control": "no-transform"}, {"Accept-Encoding": "identity, gzip;q=0.4"}):
            fields, body = self.request("GET", "/hello.txt", 200, headers={**encoded, **extra})
            self.assertNotIn("Content-Encoding", fields)
            self.assertEqual(body, raw)
            self.assertEqual(fields["ETag"], f'"{digest(raw)}"')
        fields, _ = self.request("GET", "/hello.txt", 406, headers={"Accept-Encoding": "*;q=0"})
        self.assertEqual(fields["Cache-Control"], "no-store")
        self.assertNotIn("Content-Encoding", self.request("GET", "/", 200, headers=encoded)[0])
        archive = self.site / "already.gz"
        archive.write_bytes(gzip.compress(raw))
        fields, body = self.request("GET", "/already.gz", 200, headers=encoded)
        self.assertNotIn("Content-Encoding", fields)
        self.assertEqual(body, archive.read_bytes())
        auth = {"Authorization": "Basic " + base64.b64encode(b"ht:pass").decode()}
        for url, extra in (("/protected/secret.txt", auth), ("/otd/once.txt", {})):
            fields, _ = self.request("HEAD", url, 200, headers={**encoded, **extra})
            self.assertNotIn("Content-Encoding", fields)
            self.assertEqual(fields["Cache-Control"], "no-store")
            self.request("GET", url, 406, headers={**extra, "Accept-Encoding": "gzip, identity;q=0"})
        self.assertEqual((self.site / "otd/once.txt").read_bytes(), b"download once\n")

    def test_content_codings(self):
        path = self.site / "compressed.txt"
        self.addCleanup(path.unlink, missing_ok=True)
        raw = b"readme\n" * 1024
        path.write_bytes(raw)
        url = "/" + path.name
        gzip_headers = {"Accept-Encoding": "gzip, zstd;q=0.5"}
        fields, data = self.request("GET", url, 200, headers=gzip_headers)
        self.assertEqual(fields["Content-Encoding"], "gzip")
        self.assertEqual(gzip.decompress(data), raw)
        self.assertEqual(fields["ETag"], f'"{digest(data)}"')
        vary = ",".join(fields.get_all("Vary"))
        self.assertIn("Origin", vary)
        self.assertIn("Accept-Encoding", vary)
        head, _ = self.request("HEAD", url, 200, headers=gzip_headers)
        self.assertEqual(head["Content-Length"], str(len(data)))
        self.assertEqual(head["ETag"], fields["ETag"])
        self.request("GET", url, 304, headers={**gzip_headers, "If-None-Match": fields["ETag"]})
        self.request("GET", url, 412, headers={**gzip_headers, "If-Match": '"stale"'})
        fields, data = self.request("GET", url, 200, headers={"Accept-Encoding": "zstd, gzip"})
        self.assertEqual(fields["Content-Encoding"], "zstd")
        self.assertTrue(data.startswith(bytes.fromhex("28b52ffd")))
        fields, data = self.request("GET", url, 206, headers={**gzip_headers, "Range": "bytes=1-2"})
        self.assertNotIn("Content-Encoding", fields)
        self.assertEqual(data, raw[1:3])
        raw *= 200
        path.write_bytes(raw)
        fields, data = self.request("GET", url, 200, headers=gzip_headers)
        self.assertNotIn("ETag", fields)
        self.assertEqual(gzip.decompress(data), raw)


class Public(ServerCase):
    def test_decoded_path_limits_and_inherited_auth(self):
        path = "/protected/" + "x%2F" * 126 + "new"
        self.request("GET", path, 401)
        auth = {"Authorization": "Basic " + base64.b64encode(b"ht:pass").decode()}
        self.request("GET", path, 404, headers=auth)
        self.request("POST", path + "%2Fmore", 414, b"upload")
        at_limit = ("/" + "%61" * 31) * 128
        self.request("GET", at_limit + "?query", 404)
        fields, _ = self.request("HEAD", at_limit + "b", 414)
        self.assertEqual(fields["Cache-Control"], "no-store")

    def test_listing_index_and_redirect(self):
        folder = self.site / "browse"
        folder.mkdir()
        (folder / "Zdir").mkdir()
        (folder / "Zdir/index.html").write_text("landing")
        name = "April #5 100%.txt"
        (folder / name).write_text("report")
        (folder / "b.txt").touch()
        headers, _ = self.request("GET", "/browse?q=one", 301)
        self.assertEqual(headers["Location"], "/browse/?q=one")
        _, page = self.request("GET", "/browse/", 200)
        hrefs = Links(page).hrefs
        report = "/browse/April%20%235%20100%25.txt"
        self.assertEqual([h for h in hrefs if h.startswith("/browse/")],
                         ["/browse/Zdir/", report, "/browse/b.txt"])
        self.assertIn("/", hrefs)
        self.assertNotIn(b'id="upload-form"', page)
        self.assertEqual(self.request("GET", report, 200)[1], b"report")
        self.assertEqual(self.request("GET", "/browse/Zdir/", 200)[1], b"landing")
        self.assertEqual(self.request("HEAD", "/browse/", 200)[1], b"")
        self.request("GET", report + "/.", 404)
        for path in (report, "/browse/"):
            headers, _ = self.request("PUT", path, 405)
            self.assertEqual(set(headers["Allow"].split(", ")), {"GET", "HEAD", "POST"})

    def test_validators_range_headers_and_cache(self):
        url = "/hello.txt"
        content = (self.site / "hello.txt").read_bytes()
        tag = f'"{digest(content)}"'
        for method in ("HEAD", "GET"):
            headers, data = self.request(method, url, 200)
            self.assertEqual(data, content if method == "GET" else b"")
            self.assertEqual(headers["ETag"], tag)
            self.assertEqual(headers["Content-Length"], str(len(content)))
            self.assertEqual(headers["Cache-Control"], "no-cache")
            self.assertEqual(headers["X-Second"], "two")
        last_modified = headers["Last-Modified"]
        for condition in ({"If-None-Match": tag}, {"If-Modified-Since": last_modified}):
            headers, data = self.request("GET", url, 304, headers=condition)
            self.assertEqual(data, b"")
            self.assertEqual(headers["ETag"], tag)
            self.assertEqual(headers["X-Second"], "two")
        self.request("GET", url, 412, headers={"If-Match": '"stale"'})
        for validator, status in ((tag, 206), ('"stale"', 200), (last_modified, 200)):
            headers, data = self.request("GET", url, status,
                                         headers={"If-Range": validator, "Range": "bytes=1-2"})
            self.assertEqual(data, content[1:3] if status == 206 else content)
            if status == 206:
                self.assertEqual(headers["Content-Range"], f"bytes 1-2/{len(content)}")
        headers, _ = self.request("GET", url, 416, headers={"Range": "bytes=99-"})
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("X-Second", headers)
        self.assertEqual(headers["Content-Range"], f"bytes */{len(content)}")
        for path, code in (("/no-such-file", 404), ("/protected/secret.txt", 401)):
            headers, _ = self.request("GET", path, code)
            self.assertEqual(headers["Cache-Control"], "no-store")

    def test_large_file_stream_and_resume(self):
        data = bytes(range(256)) * 4096  # exactly 1 MiB
        path = self.site / "stream.bin"
        path.write_bytes(data)
        headers, _ = self.request("HEAD", "/stream.bin", 200)
        self.assertEqual(headers["ETag"], f'"{digest(data)}"')
        data += b"!"
        path.write_bytes(data)
        headers, received = self.request("GET", "/stream.bin", 200,
                                         headers={"If-Range": headers["ETag"], "Range": "bytes=-3"})
        self.assertNotIn("ETag", headers)
        self.assertEqual(received, data)
        self.assertEqual(self.request("GET", "/stream.bin", 206,
                                      headers={"Range": "bytes=-3"})[1], data[-3:])

    def test_repeated_filters_and_redirects(self):
        archive = self.site / "archives"
        archive.mkdir()
        (archive / "report.txt").touch()
        self.request("GET", "/archives/report.txt", 404)
        self.assertNotIn("/archives/", Links(self.request("GET", "/", 200)[1]).hrefs)
        for source, dest in (("/r", "https://example.com"), ("/home", "/hello.txt")):
            self.assertEqual(self.request("GET", source, 302)[0]["Location"], dest)
        self.request("GET", "/home/child", 404)
        self.request("GET", "/protected/redirect", 401)
        auth = {"Authorization": "Basic " + base64.b64encode(b"ht:pass").decode()}
        self.request("GET", "/protected/redirect", 302, headers=auth)


class Visibility(ServerCase):
    def test_dotfiles_and_reserved_names(self):
        folder = self.site / "visibility"
        folder.mkdir()
        self.request("POST", "/visibility/.ordinary", 201, b"visible")
        self.assertEqual(self.request("GET", "/visibility/.ordinary", 200)[1], b"visible")
        hidden = [".serv-upload-private", "filtered.log"]
        for name in hidden:
            (folder / name).write_bytes(b"keep")
        if os.environ["SERV_TEST_SYMLINK"] == "1":
            (folder / "link").symlink_to("filtered.log")
            hidden.append("link")
        if os.environ["SERV_TEST_HARDLINK"] == "1":
            os.link(folder / "filtered.log", folder / "alias")
            os.link(self.site / "hello.txt", folder / "cross-dir")
            self.addCleanup((folder / "cross-dir").unlink)
            hidden.extend(["alias", "cross-dir"])
        hrefs = Links(self.request("GET", "/visibility/", 200)[1]).hrefs
        self.assertIn("/visibility/.ordinary", hrefs)
        for name in hidden:
            url = "/visibility/" + name
            with self.subTest(name=name):
                original = (folder / name).read_bytes()
                self.assertNotIn(url, hrefs)
                self.request("GET", url, 404)
                self.request("POST", url, 404, b"replacement")
                self.assertEqual((folder / name).read_bytes(), original)


class Downloads(ServerCase):
    def test_multiple_header_lines_and_range_limits(self):
        # http.client emits each differently cased key as a separate line.
        url = "/otd/once.txt"
        content = (self.site / url[1:]).read_bytes()
        tag = f'"{digest(content)}"'
        part = {"Range": "bytes=0-2"}
        for extra in ({"range": "bytes=4-5"}, {"If-Range": "W/" + tag},
                      {"If-Range": tag, "if-range": tag}, {"Range": "bytes=" + ",".join(["0-0"] * 201)}):
            self.request("GET", url, 416, headers={**part, **extra})
        self.request("GET", url, 304, headers={**part, "If-Range": "invalid",
                                              "If-None-Match": '"old"', "if-none-match": tag})
        _, received = self.request("GET", url, 206, headers={**part, "If-Match": '"old"', "if-match": tag})
        self.assertEqual(received, content[:3])
        self.assertEqual((self.site / url[1:]).read_bytes(), content)

    def test_full_download_requires_writable_parent(self):
        folder = self.site / "otd/read-only"
        folder.mkdir()
        path = folder / "report"
        content = b"report to consume once"
        path.write_bytes(content)
        folder.chmod(0o555)
        self.addCleanup(folder.chmod, 0o700)
        if os.access(folder, os.W_OK):
            self.skipTest("test user can write to a read-only directory")
        url = "/otd/read-only/report"
        headers, _ = self.request("HEAD", url, 200)
        self.request("GET", url, 304, headers={"If-None-Match": headers["ETag"]})
        _, partial = self.request("GET", url, 206, headers={"Range": "bytes=0-5"})
        self.assertEqual(partial, content[:6])
        headers, body = self.request("GET", url, 503)
        self.assertNotIn(content, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("ETag", headers)
        self.assertEqual(list(folder.iterdir()), [path])
        self.assertEqual(path.read_bytes(), content)

    def test_probes_then_consume_index(self):
        folder = self.site / "otd/book"
        folder.mkdir()
        data = b"one-time index"
        path = folder / "index.html"
        path.write_bytes(data)
        url = "/otd/book/"
        tag = f'"{digest(data)}"'
        self.request("GET", url.rstrip("/"), 301)
        self.request("GET", url, 403, headers={"Sec-Purpose": "prefetch"})
        for method, cond, code, body in [
            ("HEAD", {}, 200, b""),
            ("GET", {"If-None-Match": tag}, 304, b""),
            ("GET", {"Range": "bytes=1-3", "If-Range": tag}, 206, data[1:4]),
            ("GET", {"Range": "bytes=200-"}, 416, None),
            ("GET", {"Range": "bytes=, "}, 416, None),
            ("GET", {"Range": "bytes=0-1", "If-Range": "invalid"}, 416, None),
        ]:
            headers, received = self.request(method, url, code, headers=cond)
            self.assertEqual(headers["Cache-Control"], "no-store")
            if body is not None:
                self.assertEqual(received, body)
            self.assertEqual(path.read_bytes(), data)
        with path.open("ab"):
            self.request("GET", url, 503)
        if sys.platform != "linux":
            self.request("GET", url, 503)
            self.assertEqual(path.read_bytes(), data)
            return
        _, received = self.request("GET", url, 200, headers={"Range": "bytes=0-2", "If-Range": '"old"'})
        self.assertEqual(received, data)
        deadline = time.monotonic() + 5
        while path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(path.exists())
        self.request("GET", url + "index.html", 404)


class LogChecks(ServerCase):
    def check_log(self, query, forwarded, client):
        path = "/hello.txt?log=" + query
        _, received = self.request("GET", path, 200, headers=forwarded)
        record = (re.escape(client) + r' - - \[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] '
                  + re.escape(f'"GET {path} HTTP/1.1" 200 {len(received)}'))
        log = Path(os.environ["SERV_TEST_LOG"])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if re.search("^" + record + "$", log.read_text(), re.MULTILINE):
                return
            time.sleep(0.02)
        self.fail(f"missing access log record for {client} and {path}")


class DefaultLogs(LogChecks):
    def test_socket_address(self):
        self.check_log("socket", {"X-Forwarded-For": "192.0.2.4", "X-Real-IP": "192.0.2.5"}, "127.0.0.1")


class TrustedLogs(LogChecks):
    def test_proxy_addresses(self):
        self.check_log("chain", {"X-Forwarded-For": "192.0.2.4, 192.0.2.6", "X-Real-IP": "192.0.2.5"},
                       "192.0.2.4")
        self.check_log("real", {"X-Real-IP": "192.0.2.5"}, "192.0.2.5")
        self.check_log("invalid", {"X-Forwarded-For": "unknown"}, "127.0.0.1")


class RootRename(ServerCase):
    def test_original_root_serves_reads_and_writes(self):
        # This server has a dedicated disposable root, separate from other scenarios.
        original = self.site.with_name("moved-site")
        self.site.rename(original)
        self.site.mkdir()
        (self.site / "hello.txt").write_text("replacement")
        self.assertEqual(self.request("GET", "/hello.txt", 200)[1], b"original")
        self.request("POST", "/added.txt", 201, b"added")
        self.assertEqual((original / "added.txt").read_bytes(), b"added")
        self.assertFalse((self.site / "added.txt").exists())


class AuthCooldown(ServerCase):
    def test_failed_credentials_share_the_socket_peer(self):
        def headers(creds, attempt):
            return {"Authorization": "Basic " + base64.b64encode(creds).decode(),
                    "X-Forwarded-For": f"192.0.2.{attempt}", "X-Real-IP": f"198.51.100.{attempt}"}

        for attempt in range(8):
            creds = b"unknown:fixture" if attempt % 2 else b"reader:wrong"
            fields, _ = self.request("GET", "/hello.txt", 401, headers=headers(creds, attempt))
            self.assertIn("Basic", fields["WWW-Authenticate"])
        for attempt, creds in enumerate((b"unknown:fixture", b"reader:fixture"), 8):
            fields, _ = self.request("GET", "/hello.txt", 429, headers=headers(creds, attempt))
            self.assertIn(int(fields["Retry-After"]), range(1, 6))
            self.assertNotIn("WWW-Authenticate", fields)
            self.assertEqual(fields["Cache-Control"], "no-store")
        fields, _ = self.request("GET", "/hello.txt", 401)
        self.assertIn("Basic", fields["WWW-Authenticate"])


class Auth(ServerCase):
    def test_subtree_override(self):
        sub = self.site / "protected/nested"
        sub.mkdir()
        (sub / "report").write_text("restricted")
        path = "/protected/nested/report"
        headers, _ = self.request("GET", path, 401)
        self.assertIn("Basic", headers["WWW-Authenticate"])
        for creds, code in ((b"user:pass", 401), (b"ht:pass", 200)):
            auth = "Basic " + base64.b64encode(creds).decode()
            headers, data = self.request("GET", path, code, headers={"Authorization": auth})
            self.assertEqual(headers["Cache-Control"], "no-store")
            if code == 200:
                self.assertEqual(data, b"restricted")
        self.request("POST", "/protected/nested/new", 401, b"no credentials")
        self.assertFalse((sub / "new").exists())


if __name__ == "__main__":
    unittest.main()
