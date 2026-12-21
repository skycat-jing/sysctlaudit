import unittest

from sysctlaudit.audit import audit, shadowed, summarise, unknown_keys
from sysctlaudit.parse import parse_text


def audit_text(text, profile="all"):
    return audit(parse_text(text), profile)


class BookkeepingTests(unittest.TestCase):
    def test_summarise_counts_by_severity(self):
        counts = summarise(audit_text("net.ipv4.ip_forward = 1\n"))
        self.assertEqual(set(counts), {"high", "medium", "low"})
        self.assertGreaterEqual(counts["low"], 1)

    def test_shadowed_reports_repeated_keys(self):
        config = parse_text("kernel.sysrq = 1\nkernel.sysrq = 0\n")
        self.assertEqual(shadowed(config), [("kernel.sysrq", [1, 2])])

    def test_shadowed_empty_when_each_key_once(self):
        self.assertEqual(shadowed(parse_text("kernel.sysrq = 0\n")), [])

    def test_unknown_keys_lists_uncovered_settings(self):
        config = parse_text("kernel.sysrq = 0\nmy.custom.key = 5\n")
        self.assertEqual(unknown_keys(config), ["my.custom.key"])

    def test_unknown_keys_empty_when_all_covered(self):
        self.assertEqual(unknown_keys(parse_text("kernel.sysrq = 0\n")), [])


if __name__ == "__main__":
    unittest.main()
