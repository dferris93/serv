import concurrent.futures
import os
import sys
import threading
import time
import unittest

from client import ServerCase, digest


class SharedDirectory(ServerCase):
    def simultaneous(self, send):
        gate = threading.Barrier(2)

        def run(port):
            gate.wait(timeout=5)
            return send(port)

        ports = [self.port, int(os.environ["SERV_TEST_PEER_PORT"])]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            return list(pool.map(run, ports))

    def test_same_content_uploaded_once(self):
        data = b"shared drop"
        name = "note_" + digest(data)
        url = "/second-drop/note"
        replies = self.simultaneous(lambda port: self.exchange("POST", url, data, port=port))
        self.assertEqual(sum(status == 201 for status, _, _ in replies), 1)
        for status, headers, body in replies:
            if status == 201:
                self.check_results((headers, body), (name, "uploaded"))
            else:
                self.assertIn(status, (400, 503))
                self.check_results((headers, body), ("note", "error"))
                if status == 503:
                    self.assertEqual(headers["Retry-After"], "1")
        self.request("POST", url, 400, data)
        files = list((self.site / "second-drop").iterdir())
        self.assertEqual([file.name for file in files], [name])
        self.assertEqual(files[0].read_bytes(), data)

    @unittest.skipUnless(sys.platform == "linux", "consumption requires a Linux read lease")
    def test_file_delivered_once(self):
        path = self.site / "second-out/file"
        data = b"shared download"
        path.write_bytes(data)
        url = "/second-out/file"
        replies = self.simultaneous(lambda port: self.exchange("GET", url, port=port))
        self.assertEqual([body for status, _, body in replies if status == 200], [data])
        self.assertIn(sorted(status for status, _, _ in replies), ([200, 404], [200, 503]))
        deadline = time.monotonic() + 5
        while path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(path.exists())
        self.request("GET", url, 404)


if __name__ == "__main__":
    unittest.main()
