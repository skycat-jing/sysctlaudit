import os
import tempfile
import unittest
from pathlib import Path

from sysctlaudit.parse import SysctlError, merge, parse_file, parse_text


class ParseTests(unittest.TestCase):
    def test_basic_assignment(self):
        config = parse_text("net.ipv4.ip_forward = 0\n")
        self.assertEqual(config.settings[0].key, "net.ipv4.ip_forward")
        self.assertEqual(config.settings[0].value, "0")
        self.assertEqual(config.settings[0].line, 1)

    def test_assignment_without_spaces(self):
        config = parse_text("kernel.kptr_restrict=2")
        self.assertEqual(config.settings[0].value, "2")

    def test_comments_and_blank_lines_skipped(self):
        config = parse_text("# a comment\n\n; another\nkernel.sysrq = 0\n")
        self.assertEqual(len(config.settings), 1)
        self.assertEqual(config.settings[0].line, 4)

    def test_sysctl_dash_a_format(self):
        config = parse_text("net.ipv4.ip_forward = 1\nvm.swappiness = 60\n")
        self.assertEqual([s.key for s in config.settings], ["net.ipv4.ip_forward", "vm.swappiness"])

    def test_colon_separated_listing(self):
        config = parse_text("net.ipv4.ip_forward: 1\n")
        self.assertEqual(config.settings[0].value, "1")

    def test_quoted_value_is_unquoted(self):
        config = parse_text('kernel.core_pattern = "core"\n')
        self.assertEqual(config.settings[0].value, "core")

    def test_line_without_assignment_is_unparsed(self):
        config = parse_text("this is not a setting\nkernel.sysrq = 0\n")
        self.assertEqual(config.unparsed, (1,))
        self.assertEqual(len(config.settings), 1)

    def test_key_with_space_is_unparsed(self):
        config = parse_text("kernel sysrq = 0\n")
        self.assertEqual(config.unparsed, (1,))

    def test_effective_keeps_last_value(self):
        config = parse_text("kernel.sysrq = 1\nkernel.sysrq = 0\n")
        self.assertEqual(config.effective()["kernel.sysrq"].value, "0")
        self.assertEqual(config.effective()["kernel.sysrq"].line, 2)

    def test_bool_and_int_helpers(self):
        config = parse_text("a.b = 1\na.c = yes\na.d = off\na.e = nonsense\n")
        settings = config.effective()
        self.assertIs(settings["a.b"].as_bool, True)
        self.assertIs(settings["a.c"].as_bool, True)
        self.assertIs(settings["a.d"].as_bool, False)
        self.assertIsNone(settings["a.e"].as_bool)
        self.assertEqual(settings["a.b"].as_int, 1)
        self.assertIsNone(settings["a.e"].as_int)


class FileTests(unittest.TestCase):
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
        return Path(handle.name)

    def test_reads_file(self):
        config = parse_file(self.write("kernel.sysrq = 0\n"))
        self.assertEqual(config.settings[0].source, self.paths[0])

    def test_missing_file(self):
        with self.assertRaises(SysctlError) as caught:
            parse_file(Path("/nonexistent/sysctl.conf"))
        self.assertIn("cannot read", str(caught.exception))

    def test_binary_file(self):
        path = Path(tempfile.mkstemp(suffix=".conf")[1])
        self.paths.append(str(path))
        path.write_bytes(b"\xff\xfe\x00kernel.sysrq=0")
        with self.assertRaises(SysctlError) as caught:
            parse_file(path)
        self.assertIn("not UTF-8", str(caught.exception))


class MergeTests(unittest.TestCase):
    def test_later_file_wins(self):
        first = parse_text("kernel.sysrq = 1\n", "a.conf")
        second = parse_text("kernel.sysrq = 0\n", "b.conf")
        merged = merge([first, second])
        self.assertEqual(merged.effective()["kernel.sysrq"].value, "0")
        self.assertEqual(merged.effective()["kernel.sysrq"].source, "b.conf")

    def test_order_of_files_matters(self):
        first = parse_text("kernel.sysrq = 0\n", "a.conf")
        second = parse_text("kernel.sysrq = 1\n", "b.conf")
        self.assertEqual(merge([first, second]).effective()["kernel.sysrq"].value, "1")
        self.assertEqual(merge([second, first]).effective()["kernel.sysrq"].value, "0")

    def test_unparsed_lines_are_carried(self):
        merged = merge([parse_text("junk\n", "a"), parse_text("junk\n", "b")])
        self.assertEqual(len(merged.unparsed), 2)


if __name__ == "__main__":
    unittest.main()
