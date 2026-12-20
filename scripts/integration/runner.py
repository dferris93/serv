"""Run cases against their assigned listeners and detect unassigned tests."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

from startup import help_flags


def test_ids(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from test_ids(test)
        else:
            yield test.id()


def main(record, module, *classes):
    loader = unittest.defaultTestLoader
    if module == "--check":
        suite = loader.discover(str(Path(__file__).parent), pattern="*.py")
        if loader.errors:
            sys.exit("\n".join(loader.errors))
        expected = set(test_ids(suite))
        ran = record.read_text().splitlines()
        if not expected or set(ran) != expected or len(ran) != len(expected):
            sys.exit(f"Integration test selection mismatch. Missing {sorted(expected - set(ran))}, "
                     f"unexpected {sorted(set(ran) - expected)}, duplicates {len(ran) - len(set(ran))}")
        print(f"All {len(expected)} Python integration tests accounted for")
        help_text = subprocess.check_output([os.environ["SERV_TEST_BIN"], "-h"], text=True,
                                            stderr=subprocess.STDOUT, timeout=4)
        flags = help_flags(help_text)
        exercised = set(Path(os.environ["SERV_TEST_FLAGS"]).read_text().splitlines())
        if not flags or flags != exercised:
            sys.exit(f"CLI coverage mismatch. Missing {sorted(flags - exercised)}, "
                     f"unexpected {sorted(exercised - flags)}")
        print(f"All {len(flags)} CLI flags exercised")
        return

    names = [f"{module}.{name}" for name in classes] or [module]
    suite = loader.loadTestsFromNames(names)
    selected = list(test_ids(suite))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or not selected or result.testsRun != len(selected):
        sys.exit(f"Incomplete or failed integration suite {names}")
    if result.skipped and os.environ.get("SERV_TEST_STRICT") == "1":
        sys.exit("Skipped integration tests are forbidden in strict mode")
    with record.open("a") as out:
        for name in selected:
            print(name, file=out)


if __name__ == "__main__":
    main(Path(sys.argv[1]), *sys.argv[2:])
