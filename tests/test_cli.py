import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from sysctlaudit.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


class CliTests(unittest.TestCase):
    def setUp(self):
        self.paths = []

    def tearDown(self):
        for path in self.paths:
            os.unlink(path)

    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
        handle.write(text)
        handle.close()
        self.paths.append(handle.name)
        return handle.name

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_clean_profile_exits_zero(self):
        path = self.write("kernel.randomize_va_space = 2\n")
        code, out, _ = self.run_cli([path, "--profile", "kernel", "--allow-missing"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("no findings", out)

    def test_wrong_value_listed(self):
        path = self.write("kernel.randomize_va_space = 0\n")
        _, out, _ = self.run_cli([path, "--profile", "kernel"])
        self.assertIn("kernel.randomize_va_space = 0", out)
        self.assertIn("why:", out)

    def test_strict_exits_one(self):
        path = self.write("kernel.randomize_va_space = 0\n")
        code, _, _ = self.run_cli([path, "--strict"])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_allow_missing_hides_absent_keys(self):
        path = self.write("kernel.randomize_va_space = 2\n")
        _, out, _ = self.run_cli([path, "--profile", "kernel", "--allow-missing"])
        self.assertNotIn("fs.protected_hardlinks", out)

    def test_min_severity_filters(self):
        path = self.write("net.ipv4.ip_forward = 1\n")
        _, out, _ = self.run_cli([path, "--min-severity", "medium"])
        self.assertNotIn("net.ipv4.ip_forward", out)

    def test_json_payload(self):
        path = self.write("kernel.randomize_va_space = 0\n")
        _, out, _ = self.run_cli([path, "--json", "--profile", "kernel"])
        payload = json.loads(out)
        self.assertEqual(payload["findings"][0]["key"], "kernel.randomize_va_space")
        self.assertEqual(payload["summary"]["total"], len(payload["findings"]))

    def test_duplicate_lines_reported(self):
        path = self.write("kernel.sysrq = 1\nkernel.sysrq = 0\n")
        _, out, _ = self.run_cli([path, "--profile", "kernel", "--allow-missing"])
        self.assertIn("assigned more than once", out)
        self.assertIn("line 1, line 2", out)

    def test_uncovered_keys_are_listed(self):
        path = self.write("my.custom.key = 1\n")
        _, out, _ = self.run_cli([path, "--allow-missing"])
        self.assertIn("keys with no rule", out)

    def test_multiple_files_merge_in_order(self):
        first = self.write("kernel.sysrq = 1\n")
        second = self.write("kernel.sysrq = 0\n")
        _, out, _ = self.run_cli([first, second, "--profile", "kernel", "--allow-missing"])
        self.assertNotIn("kernel.sysrq = 1", out)

    def test_bad_file_exits_usage(self):
        code, _, err = self.run_cli(["/nonexistent/sysctl.conf"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("sysctlaudit:", err)

    def test_no_arguments_prints_help(self):
        code, _, err = self.run_cli([])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("usage:", err)


if __name__ == "__main__":
    unittest.main()
