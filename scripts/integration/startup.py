"""Exercise the real flag parser and startup error paths in a disposable directory."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


class Startup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "site/drop/sub").mkdir(parents=True)
        (self.root / "creds").write_text('{"username":"reader","password":"fixture"}')
        (self.root / "partial").write_text('{"username":"reader"}')
        (self.root / "invalid").write_text("invalid data")
        self.env = os.environ.copy()
        self.env.pop("SERV_TEST_MISSING", None)

    def run_serv(self, *args, **streams):
        # Port zero lets a mistakenly accepted configuration actually start.
        # The deadline then fails the case and subprocess.run reaps the server.
        return subprocess.run(
            [binary, "-ip", "127.0.0.1", "-port", "0", "-dir", "site", *args],
            cwd=self.root, env=self.env, timeout=4, text=True,
            stdout=streams.get("stdout", subprocess.PIPE),
            stderr=streams.get("stderr", subprocess.PIPE),
        )

    def test_help(self):
        help_result = self.run_serv("-h")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("127.0.0.1", help_result.stderr)
        self.assertIn("(default 8889)", help_result.stderr)

    def test_documented_options_match_help(self):
        result = self.run_serv("-h")
        self.assertEqual(result.returncode, 0)
        flags = set(re.findall(r"^  (-[a-z]+)\b", result.stderr, re.MULTILINE))
        self.assertTrue(flags)
        repo = Path(__file__).resolve().parents[2]
        readme = (repo / "README.md").read_text()
        documented = set(re.findall(r"^\| `(-[a-z]+)\b", readme, re.MULTILINE))
        self.assertEqual(documented, flags)
        agent_guide = (repo / "AGENTS.md").read_text()
        for flag in flags:
            self.assertIn(f"`{flag}`", agent_guide)

    def test_rejected_configuration(self):
        cases = [
            (["site"], "unexpected positional arguments"),
            (["-unknown"], "flag provided but not defined"),
            (["-port", "invalid"], "invalid value"),
            (["-port", "65536"], "Error starting server"),
            (["-ip", "[127.0.0.1]"], "IPv6"),
            (["-dir", "missing"], "Error getting working directory"),
            (["-dir", "creds"], "not a directory"),
            (["-allowedips", ", "], "-allowedips"),
            (["-allowedips", "bad"], "invalid allowed IP"),
            (["-allowedips", "127.0.0.1/42"], "invalid allowed subnet"),
            (["-filter", "["], "invalid -filter"),
            (["-header", "missing delimiter"], "invalid -header"),
            (["-redirect", "/from:/to", "-redirect", "/incomplete"], "-redirect"),
            (["-redirect", "relative:/to"], "-redirect"),
            (["-redirect", "/from: "], "-redirect"),
            (["-redirect", "/from:/to\n"], "-redirect"),
            (["-redirect", "/from:/bad%ZZ"], "-redirect"),
            (["-redirect", "/from:https://[::1/"], "-redirect"),
            (["-redirect", "/from:https://:8443/"], "-redirect"),
            (["-uploadmaxmb", "9000000000000"], "largest supported"),
            (["-otd", "missing"], "one-time download"),
            (["-otu", str(self.root)], "one-time upload"),
            (["-otd", "drop", "-otu", "drop/sub"], "overlaps"),
            (["-cert", "invalid"], "both -cert and -key"),
            (["-key", "invalid"], "both -cert and -key"),
            (["-cacert", "invalid"], "-cacert requires"),
            (["-mtls", "-cert", "invalid", "-key", "invalid"], "-mtls requires"),
            (["-cert", "invalid", "-key", "invalid"], "Error configuring TLS"),
            (["-username", "reader"], "both username and password"),
            (["-password", "env:SERV_TEST_MISSING"], "not set"),
            (["-username", "file:invalid", "-password", "test"], "as JSON"),
            (["-username", "reader", "-password", "file:partial"], "password missing"),
            (["-username", "reader", "-password", "file:site"], "regular"),
            (["-log", "creds", "-username", "file:creds", "-password", "file:creds"], "shares a file"),
            (["-log", "site"], "Error opening log file"),
        ]
        for flag in ("-dir", "-ip", "-username", "-password", "-cert", "-key", "-cacert",
                     "-otu", "-otd"):
            cases.append(([flag, ""], "nonempty"))
        for args, reason in cases:
            with self.subTest(args=args):
                result = self.run_serv(*args)
                self.assertIn(result.returncode, (1, 2))
                self.assertIn(reason, result.stderr)
        self.assertEqual((self.root / "creds").read_text(), '{"username":"reader","password":"fixture"}')

    def test_protected_output(self):
        path = self.root / "creds"
        original = path.read_bytes()
        with path.open("a") as out:
            result = self.run_serv("-username", "file:creds", "-password", "file:creds",
                                   stdout=out, stderr=out)
            self.assertEqual(result.returncode, 1)
            result = self.run_serv("-unknown", "-username=file:creds", stderr=out)
            self.assertEqual(result.returncode, 2)
        self.assertEqual(path.read_bytes(), original)
        result = self.run_serv("-username", "file:missing", "-password", "file:missing",
                               "-log", "missing")
        self.assertEqual(result.returncode, 1)
        self.assertIn("protected inputs", result.stderr)
        self.assertFalse((self.root / "missing").exists())

    def test_inherited_log_records_survive_startup(self):
        # Service managers can pass two open descriptors for a persistent log.
        # A literal password warning uses stdout, and a startup error uses stderr.
        path = self.root / "combined.log"
        previous = b"saved log records\n"
        path.write_bytes(previous)
        with path.open("r+b") as out, path.open("r+b") as diagnostic:
            out.seek(2)
            diagnostic.seek(5)
            result = self.run_serv("-username", "reader", "-password", "fixture", "-port", "65536",
                                   stdout=out, stderr=diagnostic)
            self.assertEqual(result.returncode, 1)
            self.assertEqual((out.tell(), diagnostic.tell()), (2, 5))
        records = path.read_bytes()
        self.assertTrue(records.startswith(previous))
        self.assertIn(b"Warning: password provided", records[len(previous):])
        self.assertIn(b"Error starting server", records[len(previous):])

    def test_recovery_files_are_preserved_when_configuring_logs(self):
        recovery = self.root / "site/.serv-upload-hold-fixture"
        recovery.mkdir()
        alias = self.root / "saved"
        alias.symlink_to(recovery, target_is_directory=True)
        report = recovery / "report"
        original = b"report saved for recovery\n"
        report.write_bytes(original)
        for directory in (recovery, alias):
            for name in ("report", "new.log"):
                with self.subTest(directory=directory.name, name=name):
                    result = self.run_serv("-log", str(directory / name))
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("Error opening log file", result.stderr)
                    self.assertEqual(report.read_bytes(), original)
                    self.assertFalse((recovery / "new.log").exists())

        with report.open("r+b") as diagnostic:
            result = self.run_serv("-unknown", stderr=diagnostic)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(diagnostic.tell(), 0)
        self.assertEqual(report.read_bytes(), original)


if __name__ == "__main__":
    binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
