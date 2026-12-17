"""Fixture tests for nps_auth_triage.py. Run: python3 -m unittest discover -s tests"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nps_auth_triage.py")
FIX = os.path.join(ROOT, "fixtures")
PW = "SyntheticPw" + "Value1"


def run(*args):
    p = subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def fx(name):
    return os.path.join("fixtures", name)


def summary(out, label):
    m = re.search(r"^  " + re.escape(label) + r": (\d+)$", out, re.M)
    return int(m.group(1)) if m else None


class Parsers(unittest.TestCase):
    def test_detects_and_parses_each_format(self):
        for name, fmt in (("clean-ias.log", "IAS"), ("clean-dts.xml", "DTS XML"),
                          ("clean-csv.log", "CSV"), ("clean-export.csv", "CSV")):
            with self.subTest(name=name):
                code, out, err = run(fx(name))
                self.assertEqual(code, 0, out + err)
                self.assertIn("format=" + fmt, out)
                self.assertIn("Records used: 5", out)  # request and accounting are ignored

    def test_same_records_give_same_findings(self):
        outs = []
        for name in ("clean-ias.log", "clean-dts.xml", "clean-csv.log", "clean-export.csv"):
            _, out, _ = run(fx(name))
            outs.append(out[out.index("SUMMARY"):])
        self.assertEqual(len(set(outs)), 1)

    def test_multiple_files(self):
        code, out, _ = run(fx("clean-ias.log"), fx("clean-dts.xml"))
        self.assertEqual(code, 0)
        self.assertIn("Records used: 10", out)


class Checks(unittest.TestCase):
    def test_clean_fixture_has_no_findings(self):
        code, out, _ = run(fx("clean-csv.log"))
        self.assertEqual(code, 0)
        for label in ("D1 Password spraying", "D2 Repeated failures", "D3 Success after failures",
                      "D4 Off-hours lockout", "D5 Off-hours success (context)"):
            self.assertEqual(summary(out, label), 0, label)

    def test_d1_spray_at_threshold(self):
        code, out, _ = run(fx("spray-csv.log"))
        self.assertEqual(code, 1)
        self.assertEqual(summary(out, "D1 Password spraying"), 1)
        self.assertIn("198.51.100.20", out)

    def test_d1_spray_below_threshold(self):
        code, out, _ = run(fx("spray-below-csv.log"))
        self.assertEqual(code, 0)
        self.assertEqual(summary(out, "D1 Password spraying"), 0)

    def test_d1_spray_found_when_window_starts_late(self):
        code, out, _ = run(fx("spray-sliding-csv.log"))
        self.assertEqual(code, 1)
        self.assertEqual(summary(out, "D1 Password spraying"), 1)

    def test_d2_repeat_at_threshold(self):
        code, out, _ = run(fx("repeat-ias.log"))
        self.assertEqual(code, 1)
        self.assertEqual(summary(out, "D2 Repeated failures"), 1)
        self.assertIn("203.0.113.30", out)
        self.assertIn("wired", out)

    def test_d2_repeat_below_threshold(self):
        code, out, _ = run(fx("repeat-below-ias.log"))
        self.assertEqual(code, 0)
        self.assertEqual(summary(out, "D2 Repeated failures"), 0)

    def test_d3_success_after_failures(self):
        code, out, _ = run(fx("success-after-dts.xml"))
        self.assertEqual(code, 1)
        self.assertEqual(summary(out, "D3 Success after failures"), 1)

    def test_d3_below_threshold(self):
        code, out, _ = run(fx("success-after-below-dts.xml"))
        self.assertEqual(summary(out, "D3 Success after failures"), 0)

    def test_d4_and_d5_off_hours(self):
        code, out, _ = run(fx("offhours-csv.log"))
        self.assertEqual(code, 1)
        self.assertEqual(summary(out, "D4 Off-hours lockout"), 2)  # 22:30 weekday, Saturday
        d4 = out[out.index("D4 OFF-HOURS LOCKOUT"):out.index("D5 OFF-HOURS")]
        self.assertIn("erin", d4)
        self.assertIn("gina", d4)
        self.assertNotIn("frank", d4)
        self.assertEqual(summary(out, "D5 Off-hours success (context)"), 2)  # 19:00 and 18:00
        d5 = out[out.index("D5 OFF-HOURS"):out.index("SKIPPED")]
        self.assertIn("henry", d5)
        self.assertIn("iris", d5)
        self.assertNotIn("jack", d5)

    def test_skipped_record_is_listed(self):
        _, out, _ = run(fx("offhours-csv.log"))
        self.assertEqual(summary(out, "Skipped records"), 1)
        self.assertIn("line 7: bad or missing time", out)

    def test_config_changes_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "t.conf")
            with open(cfg, "w") as fh:
                fh.write("# test\nSPRAY_USERS=9\n")
            code, out, _ = run(fx("spray-below-csv.log"), "--config", cfg)
            self.assertEqual(code, 1)
            self.assertIn("SPRAY_USERS=9", out)


class Safety(unittest.TestCase):
    def test_no_password_value_in_report(self):
        for name in ("clean-ias.log", "clean-dts.xml", "clean-export.csv"):
            with self.subTest(name=name):
                _, out, err = run(fx(name))
                self.assertNotIn(PW, out + err)

    def test_output_file_and_ascii(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "report.txt")
            code, out, _ = run(fx("spray-csv.log"), "--output", path)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            with open(path, "rb") as fh:
                data = fh.read()
            data.decode("ascii")
            self.assertIn(b"NPS AUTH TRIAGE REPORT", data)

    def test_input_errors_exit_2(self):
        self.assertEqual(run(fx("missing.log"))[0], 2)
        self.assertEqual(run(fx("unknown.txt"))[0], 2)
        self.assertEqual(run()[0], 2)
        self.assertEqual(run(fx("clean-csv.log"), "--config", fx("missing.conf"))[0], 2)

    def test_no_network_modules(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        bad = re.findall(r"^\s*(?:import|from)\s+(socket|urllib|http|ftplib|smtplib|ssl|"
                         r"xmlrpc|asyncio|requests)\b", src, re.M)
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
