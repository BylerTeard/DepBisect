import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from depbisect import lockfiles
from depbisect.__main__ import main
from depbisect.core import Outcome

ROOT = Path(__file__).resolve().parents[1]
UV_GOOD = ROOT / "tests/fixtures/good.uv.lock"
UV_BAD = ROOT / "tests/fixtures/bad.uv.lock"
OLD = b"\xef\xbb\xbfidna==3.10\r\n"
NEW = b"idna==3.11\n"
UPGRADE = [{"name": "idna", "before": "3.10", "after": "3.11"}]
DOWNGRADE = [{"name": "idna", "before": "3.11", "after": "3.10"}]


class StdinSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.new = self.root / "new.txt"
        self.new.write_bytes(NEW)

    def run_main(self, data, *argv, probe=None):
        """Return the exit code, stdout and how many bytes of standard input were read."""
        stdin = None if data is None else io.TextIOWrapper(io.BytesIO(data))
        output = io.StringIO()
        with patch("sys.stdin", stdin), patch("depbisect.__main__.Runner", return_value=probe), \
                contextlib.redirect_stdout(output):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue(), stdin and stdin.buffer.tell()

    def execution(self):
        return ["--project", str(self.root), "--wheelhouse", str(self.root), "--execute", "--json",
                "--test", "python"]

    def test_flat_pipe_on_either_side_of_diff(self):
        for argv, expected in ((["-", str(self.new)], UPGRADE), ([str(self.new), "-"], DOWNGRADE)):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "depbisect", "diff", *argv, "--input-format", "flat", "--json"],
                    cwd=ROOT, input=OLD, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), expected)

    def test_bisect_and_probe_hash_the_raw_bytes(self):
        def regression(changes):
            return (Outcome.FAIL, "test exit 1") if changes else (Outcome.PASS, "test exit 0")

        piped, saved = hashlib.sha256(OLD).hexdigest(), hashlib.sha256(NEW).hexdigest()
        for argv, changes, hashes in (
            (["-", str(self.new)], UPGRADE, (piped, saved)),
            ([str(self.new), "-"], DOWNGRADE, (saved, piped)),
        ):
            with self.subTest(argv=argv):
                code, output, _ = self.run_main(OLD, "bisect", *argv, "--input-format", "flat",
                                                *self.execution(), probe=regression)
                report = json.loads(output)
                self.assertEqual((code, report["status"], report["changes"]), (0, "FOUND", changes))
                self.assertEqual((report["inputs"]["good_sha256"], report["inputs"]["bad_sha256"]), hashes)
        code, output, _ = self.run_main(OLD, "probe", "-", "--input-format", "flat",
                                        *self.execution(), probe=regression)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["inputs"]["snapshot_sha256"], piped)

    @unittest.skipUnless(lockfiles.tomllib, "uv lock parsing requires Python 3.11")
    def test_uv_lock_for_every_command(self):
        data = UV_GOOD.read_bytes()
        code, output, _ = self.run_main(data, "diff", "-", str(UV_BAD), "--input-format", "uv", "--json")
        self.assertEqual((code, json.loads(output)), (0, UPGRADE))
        # Only the piped side needs a format. The other is still detected.
        code, output, _ = self.run_main(data, "diff", "-", str(UV_BAD), "--good-format", "uv", "--json")
        self.assertEqual((code, json.loads(output)), (0, UPGRADE))
        code, output, _ = self.run_main(data, "probe", "-", "--input-format", "uv", *self.execution(),
                                        probe=lambda changes: (Outcome.PASS, "test exit 0"))
        inputs = json.loads(output)["inputs"]
        self.assertEqual((code, inputs["snapshot"]["format"]), (0, "uv"))
        self.assertEqual(inputs["snapshot_sha256"], hashlib.sha256(data).hexdigest())
        # These two only read uv locks and need no format option.
        code, output, _ = self.run_main(data, "explain", "-", "idna")
        self.assertEqual((code, output), (0, "depbisect-lock-example -> idna\n"))
        target = self.root / "pins.txt"
        self.assertEqual(self.run_main(data, "export-pins", "-", "--output", str(target))[0], 0)
        self.assertEqual(target.read_bytes(), b"certifi==2025.8.3\nidna==3.10\n")

    def check_error(self, data, argv, category, message):
        code, output, consumed = self.run_main(data, argv[0], "--json-errors", *argv[1:])
        self.assertEqual(code, 2)
        error = json.loads(output)["error"]
        self.assertEqual(error["category"], category)
        self.assertIn(message, error["message"])
        return consumed

    def test_usage_errors_do_not_wait_for_input(self):
        new = str(self.new)
        for argv, message in (
            (["diff", "-", "-", "--input-format", "flat"], "only one snapshot"),
            (["bisect", "-", "-", "--input-format", "flat", *self.execution()], "only one snapshot"),
            (["diff", "-", new], "explicit format"),
            (["diff", new, "-", "--good-format", "flat"], "explicit format"),
            (["diff", "-", new, "--input-format", "flat", "--good-format", "auto"], "explicit format"),
            (["bisect", new, "-", *self.execution()], "explicit format"),
            (["probe", "-", *self.execution()], "explicit format"),
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.check_error(OLD, argv, "usage", message), 0)

    def test_invalid_input_is_reported_as_stdin(self):
        argv = ["diff", "-", str(self.new), "--input-format", "flat"]
        self.check_error(b"idna==3.10\npkg>=2\n", argv, "snapshot", "<stdin>:2: expected an exact")
        self.check_error(b"\xff", argv, "snapshot", "")
        self.check_error(None, argv, "path", "standard input is closed")
        if lockfiles.tomllib:
            argv[-1] = "uv"
            self.check_error(OLD, argv, "snapshot", "<stdin>: invalid uv TOML")

    def test_file_named_like_the_stdin_argument(self):
        (self.root / "-").write_bytes(OLD)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        code, output, consumed = self.run_main(b"not a pin", "diff", "./-", "new.txt", "--json")
        self.assertEqual((code, json.loads(output), consumed), (0, UPGRADE, 0))


if __name__ == "__main__":
    unittest.main()
