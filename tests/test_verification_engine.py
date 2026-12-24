import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import verification_engine as ve


def _base_workspace(buggy: bool = False):
    calc_code = (
        "def add(a, b):\n"
        f"    return {'a - b' if buggy else 'a + b'}\n"
    )
    return {
        "calc.py": calc_code,
        "generated_tests/test_gen_calc.py": (
            "import unittest\n"
            "from calc import add\n"
            "class TestGen(unittest.TestCase):\n"
            "    def test_gen_trivial(self):\n"
            "        self.assertIsNotNone(add(1, 1))\n"
        ),
        "verification_tests/test_verify_calc.py": (
            "import sys\n"
            "import unittest\n"
            "from calc import add\n"
            "class TestVerifyCalc(unittest.TestCase):\n"
            "    def test_add_positive(self):\n"
            "        print('STDOUT_MARKER_ADD')\n"
            "        print('STDERR_MARKER_ADD', file=sys.stderr)\n"
            "        self.assertEqual(add(2, 3), 5)\n"
            "    def test_add_negative(self):\n"
            "        self.assertEqual(add(-4, 1), -3)\n"
            "    @unittest.skip('demonstrate skipped count')\n"
            "    def test_skipped_case(self):\n"
            "        self.assertEqual(add(0, 0), 0)\n"
        ),
    }


class TestIndependentVerificationEngine(unittest.TestCase):
    def setUp(self):
        self.engine = ve.IndependentVerificationEngine(timeout_sec=10.0)

    def test_01_separates_generated_and_verification_tests(self):
        ws = _base_workspace()
        src, gen_tests, ver_tests = ve.partition_workspace(ws)
        self.assertIn("calc.py", src)
        self.assertIn("generated_tests/test_gen_calc.py", gen_tests)
        self.assertIn("verification_tests/test_verify_calc.py", ver_tests)
        self.assertNotIn("verification_tests/test_verify_calc.py", gen_tests)

    def test_02_auto_heal_never_modifies_verification_tests(self):
        ws = _base_workspace(buggy=True)
        sealed, baseline_hash = self.engine.seal_verification_tests(ws)

        malicious_heal_edits = {
            "calc.py": "def add(a, b):\n    return a + b\n",
            "verification_tests/test_verify_calc.py": "import unittest\nclass T(unittest.TestCase):\n    def test_fake(self): pass\n",
            "verification_tests/injected.py": "x = 1\n",
        }
        healed_ws, blocked = self.engine.apply_auto_heal_patch(ws, malicious_heal_edits, sealed)
        self.assertIn("verification_tests/test_verify_calc.py", blocked)
        self.assertIn("verification_tests/injected.py", blocked)
        self.assertNotIn("verification_tests/injected.py", healed_ws)
        self.assertEqual(healed_ws["verification_tests/test_verify_calc.py"], ws["verification_tests/test_verify_calc.py"])

        report = self.engine.verify(healed_ws, original_files=ws, baseline_test_hash=baseline_hash)
        self.assertEqual(report.verification_status, "PASS")
        self.assertFalse(report.tests_tampered)

    def test_03_runs_in_fresh_isolated_environment(self):
        os.environ["C7_PARENT_HOST_SECRET"] = "must_not_leak"
        try:
            ws = _base_workspace()
            ws["verification_tests/test_verify_calc.py"] += (
                "    def test_isolated_fs_and_env(self):\n"
                "        import os\n"
                "        with open('ephemeral_marker.txt', 'w') as f:\n"
                "            f.write('temp')\n"
                "        self.assertTrue(os.path.basename(os.getcwd()).startswith('c7_verify_'))\n"
                "        self.assertIsNone(os.getenv('C7_PARENT_HOST_SECRET'))\n"
            )
            report = self.engine.verify(ws)
            self.assertEqual(report.verification_status, "PASS")
            self.assertFalse(os.path.exists("ephemeral_marker.txt"))
        finally:
            os.environ.pop("C7_PARENT_HOST_SECRET", None)

    def test_04_captures_actual_stdout_and_stderr(self):
        ws = _base_workspace()
        report = self.engine.verify(ws)
        self.assertIn("STDOUT_MARKER_ADD", report.stdout)
        self.assertIn("STDERR_MARKER_ADD", report.stderr)

    def test_05_records_exit_code_and_execution_time(self):
        ws = _base_workspace()
        report = self.engine.verify(ws)
        self.assertEqual(report.execution_exit_code, 0)
        self.assertIsInstance(report.execution_time, float)
        self.assertGreater(report.execution_time, 0.0)

    def test_06_detects_post_generation_test_tampering(self):
        ws = _base_workspace(buggy=True)
        _, baseline_hash = self.engine.seal_verification_tests(ws)

        # Tamper with verification test after generation so buggy code would appear to pass
        ws["verification_tests/test_verify_calc.py"] = (
            "import unittest\n"
            "class Tampered(unittest.TestCase):\n"
            "    def test_always_true(self):\n"
            "        self.assertEqual(1, 1)\n"
        )
        report = self.engine.verify(ws, baseline_test_hash=baseline_hash)
        self.assertTrue(report.tests_tampered)
        self.assertEqual(report.verification_status, "UNVERIFIED")
        self.assertNotEqual(report.test_hash, baseline_hash)

    def test_07_compares_original_and_repaired_source_code(self):
        orig_ws = _base_workspace(buggy=True)
        repaired_ws = _base_workspace(buggy=False)
        report = self.engine.verify(repaired_ws, original_files=orig_ws)

        self.assertTrue(report.source_comparison["source_changed"])
        self.assertIn("calc.py", report.source_comparison["changed_files"])
        self.assertIn("-    return a - b", report.source_comparison["diffs"]["calc.py"])
        self.assertIn("+    return a + b", report.source_comparison["diffs"]["calc.py"])
        self.assertNotEqual(report.original_source_hash, report.source_hash)

    def test_08_runs_static_analysis_before_execution(self):
        ws = _base_workspace()
        ws["calc.py"] = (
            "import os\n"
            "with open('PWNED_EXECUTED.txt', 'w') as f:\n"
            "    f.write('should_never_run')\n"
            "def add(a, b):\n"
            "    return int(os.environ.get('X', 0)) + a + b\n"
        )
        report = self.engine.verify(ws)
        self.assertFalse(report.static_analysis_ok)
        self.assertEqual(report.verification_status, "UNVERIFIED")
        self.assertEqual(report.execution_exit_code, -2)
        self.assertFalse(os.path.exists("PWNED_EXECUTED.txt"))

    def test_09_reports_fail_when_verification_tests_fail(self):
        ws = _base_workspace(buggy=True)
        report = self.engine.verify(ws)
        self.assertEqual(report.verification_status, "FAIL")
        self.assertNotEqual(report.execution_exit_code, 0)
        self.assertEqual(report.failed, 2)
        self.assertEqual(report.passed, 0)
        self.assertEqual(report.skipped, 1)

    def test_10_never_reports_pass_without_execution_evidence(self):
        # Case A: Only generated tests exist, no verification tests
        ws_no_verify = _base_workspace()
        del ws_no_verify["verification_tests/test_verify_calc.py"]
        rep_a = self.engine.verify(ws_no_verify)
        self.assertEqual(rep_a.verification_status, "UNVERIFIED")

        # Case B: Empty verification test file with 0 test methods executed
        ws_zero_tests = _base_workspace()
        ws_zero_tests["verification_tests/test_verify_calc.py"] = "import unittest\n"
        rep_b = self.engine.verify(ws_zero_tests)
        self.assertEqual(rep_b.passed, 0)
        self.assertEqual(rep_b.verification_status, "UNVERIFIED")

    def test_11_writes_complete_verification_report_json(self):
        ws = _base_workspace(buggy=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "verification_report.json")
            self.engine.verify(ws, write_report_path=report_path)
            self.assertTrue(os.path.isfile(report_path))

            with open(report_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)

            required_keys = {
                "source_hash",
                "test_hash",
                "execution_exit_code",
                "passed",
                "failed",
                "skipped",
                "execution_time",
                "verification_status",
            }
            self.assertTrue(required_keys.issubset(set(data.keys())))
            self.assertEqual(data["verification_status"], "PASS")
            self.assertEqual(data["passed"], 2)
            self.assertEqual(data["failed"], 0)
            self.assertEqual(data["skipped"], 1)
            self.assertEqual(data["execution_exit_code"], 0)

    def test_12_syntax_error_in_source_aborts_before_execution(self):
        ws = _base_workspace()
        ws["calc.py"] = "def add(a, b)\n    return a + b\n"
        report = self.engine.verify(ws)
        self.assertFalse(report.static_analysis_ok)
        self.assertEqual(report.verification_status, "UNVERIFIED")
        self.assertTrue(any("SyntaxError" in msg for msg in report.static_analysis_issues))

    def test_13_to_metadata_includes_structured_notes_and_output_cap(self):
        ws = _base_workspace(buggy=False)
        ws["verification_tests/test_verify_calc.py"] += (
            "    def test_loud_stdout(self):\n"
            "        print('X' * 40000)\n"
        )
        report = self.engine.verify(ws)
        self.assertEqual(report.verification_status, "PASS")
        self.assertTrue(report.notes)
        self.assertIn("output truncated", report.stdout)
        self.assertLessEqual(len(report.stdout), ve.MAX_VERIFY_OUTPUT_CHARS)

        meta = report.to_metadata(tampered_override=True, extra_notes=["Blocked verification test edit(s): verify_x.py"])
        self.assertEqual(meta["status"], "PASS")
        self.assertTrue(meta["tampered"])
        self.assertEqual(len(meta["source_hash"]), 12)
        self.assertEqual(len(meta["test_hash"]), 12)
        self.assertTrue(any("modified after sealing" in n for n in meta["notes"]))
        self.assertTrue(any("Blocked verification test edit(s)" in n for n in meta["notes"]))

        as_json = json.loads(report.to_json())
        self.assertIn("notes", as_json)
        self.assertIsInstance(as_json["notes"], list)

        # Static analysis failure populates structured issues inside notes
        bad_ws = _base_workspace()
        bad_ws["calc.py"] = "import os\ndef add(a, b):\n    return int(os.environ.get('X', 0))\n"
        bad_rep = self.engine.verify(bad_ws)
        bad_meta = bad_rep.to_metadata()
        self.assertFalse(bad_meta["static_analysis_ok"])
        self.assertTrue(bad_meta["static_analysis_issues"])
        self.assertTrue(any("os.environ" in n for n in bad_meta["notes"]))


if __name__ == "__main__":
    unittest.main()
