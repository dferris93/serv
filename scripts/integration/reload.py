"""Exercise certificate changes over actual mTLS handshakes without SNI."""

import http.client
import os
from pathlib import Path
import shutil
import signal
import ssl
import subprocess
import time
import unittest

from client import ServerCase


class Reload(ServerCase):
    def test_rotation(self):
        tls = self.site / "tls"
        rotation = self.site / "rotation"
        key = rotation / "active.key"
        cert = rotation / "active.pem"
        log = Path(os.environ["SERV_TEST_LOG"])
        context = ssl.create_default_context(cafile=tls / "ca.pem")
        context.load_cert_chain(tls / "client.pem", tls / "client.key")

        def connect():
            conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=5)
            self.addCleanup(conn.close)
            conn.connect()
            return conn

        def reload(expected):
            start = log.stat().st_size
            os.kill(int(os.environ["SERV_TEST_PID"]), signal.SIGHUP)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if expected in log.read_bytes()[start:]:
                    return
                time.sleep(.02)
            self.fail(f"no SIGHUP result matching {expected!r}")

        original = connect()
        sock = original.sock
        before = sock.getpeercert(binary_form=True)

        def reject_pair(reason):
            result = subprocess.run(
                [os.environ["SERV_TEST_BIN"], "-port", "0", "-cert", cert, "-key", key],
                cwd=self.site, capture_output=True, timeout=4,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Error configuring TLS: " + reason, result.stderr)
            reload(b"TLS certificate reload failed, retaining previous pair: " + reason)
            self.assertEqual(connect().sock.getpeercert(binary_form=True), before)

        # Append an unrelated intermediate to the root-issued leaf.
        chain = self.site.parent / "chain"
        cert.write_bytes((tls / "server.pem").read_bytes() + (chain / "issuer.pem").read_bytes())
        reject_pair(b"certificate 2 does not sign the previous certificate")
        shutil.copyfile(tls / "server.pem", cert)

        # Replace the key independently, then try a matching client-only pair.
        key.rename(rotation / "first.key")
        shutil.copyfile(tls / "client.key", key)
        reload(b"TLS certificate reload failed")
        self.assertEqual(connect().sock.getpeercert(binary_form=True), before)
        shutil.copyfile(tls / "client.pem", cert)
        reject_pair(b"certificate 1 disallows TLS server authentication")

        # Switch from the directly signed leaf to one issued by an intermediate.
        key.rename(rotation / "failed.key")
        shutil.copyfile(tls / "server.key", key)
        shutil.copyfile(chain / "server-chain.pem", cert)
        reload(b"TLS certificate reloaded")
        expected = ssl.PEM_cert_to_DER_cert((chain / "server.pem").read_text())
        self.assertNotEqual(expected, before)
        self.assertEqual(connect().sock.getpeercert(binary_form=True), expected)
        original.request("GET", "/hello.txt")
        self.assertEqual(original.getresponse().read(), b"hello\n")
        self.assertIs(original.sock, sock)

        key.rename(rotation / "second.key")
        shutil.copyfile(tls / "server.key", key)
        shutil.copyfile(tls / "server.pem", cert)
        reload(b"TLS certificate reloaded")
        current = connect()
        self.assertEqual(current.sock.getpeercert(binary_form=True), before)
        for name in ("first.key", "failed.key", "second.key", "active.key"):
            for method in ("GET", "POST"):
                current.request(method, "/rotation/" + name, b"test" if method == "POST" else None)
                response = current.getresponse()
                self.assertEqual(response.status, 404)
                response.read()


if __name__ == "__main__":
    unittest.main()
