"""Проверка, что CLI формирует отчёт без сетевого доступа."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CliSmokeTests(unittest.TestCase):
    def test_local_file_scan_writes_api_report(self) -> None:
        source = """
        fetch('/k/api/login', { method: 'POST' });
        fetch('/k/api/me?tenant=12');
        """
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            source_path = temp / "bundle.js"
            report_path = temp / "report.json"
            source_path.write_text(source, encoding="utf-8")

            completed = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT_ROOT / "main.py"),
                    "--file",
                    str(source_path),
                    "--origin",
                    "https://example.test",
                    "--out",
                    str(report_path),
                ],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("██████╗░░░░██╗░░░██╗", completed.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            endpoints = {
                (item["path"], item["method"])
                for item in report["api_endpoints"]
            }
            self.assertIn(("/k/api/login", "POST"), endpoints)
            self.assertIn(("/k/api/me", "GET"), endpoints)
            self.assertEqual(report["version"], "3.6.5")

    def test_banner_is_printed_for_help(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), "--help"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("██████╗░░░░██╗░░░██╗", completed.stderr)
        self.assertIn("usage:", completed.stdout.lower())

    def test_module_entrypoint_also_prints_banner(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "js_bundle_recon", "--help"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("██████╗░░░░██╗░░░██╗", completed.stderr)
        self.assertIn("usage:", completed.stdout.lower())

    def test_banner_does_not_pollute_json_stdout(self) -> None:
        source = "fetch('/k/api/me');"
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = Path(temp_dir) / "bundle.js"
            source_path.write_text(source, encoding="utf-8")

            completed = subprocess.run(
                [
                    sys.executable,
                    str(PROJECT_ROOT / "main.py"),
                    "--file",
                    str(source_path),
                ],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("██████╗░░░░██╗░░░██╗", completed.stderr)
        report = json.loads(completed.stdout)
        self.assertIn("api_endpoints", report)


if __name__ == "__main__":
    unittest.main()
