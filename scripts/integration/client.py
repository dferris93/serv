"""HTTP assertions shared by the live-server integration cases."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import unittest


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ServerCase(unittest.TestCase):
    def setUp(self):
        self.port = int(os.environ["SERV_TEST_PORT"])
        self.site = Path(os.environ["SERV_TEST_SITE"])

    def exchange(self, method, path, body=None, headers=None, *, port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    def request(self, method, path, status, body=None, headers=None):
        actual, fields, data = self.exchange(method, path, body, headers)
        self.assertEqual(actual, status, f"{method} {path}: {data[:200]!r}")
        return fields, data

    def check_form_headers(self, fields):
        self.assertEqual(fields.get_content_type(), "text/html")
        self.assertEqual(fields.get("Content-Security-Policy"), "frame-ancestors 'self'")
        self.assertEqual(fields.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertEqual(fields.get("X-Content-Type-Options"), "nosniff")

    def check_results(self, response, *files):
        headers, data = response
        self.assertEqual(headers.get_content_type(), "application/json")
        result = json.loads(data)
        uploaded = sum(status == "uploaded" for _, status in files)
        self.assertEqual(result["uploaded"], uploaded)
        self.assertEqual(result["failed"], len(files) - uploaded)
        self.assertEqual([(f["name"], f["status"]) for f in result["files"]], list(files))
