import json
import unittest
from pathlib import Path

from secrets_scanner import Finding, scan_file, write_report


FIXTURE_DIR = Path(__file__).parent / "fixtures"


class SecretScannerTests(unittest.TestCase):
   def test_leaky_fixture_triggers_findings(self) -> None:
      leaky_file = FIXTURE_DIR / "leaky_sample.yaml"
      findings = list(scan_file(leaky_file))
      types = {finding.secret_type for finding in findings}

      self.assertIn("openai_api_key", types)
      self.assertIn("aws_access_key_id", types)
      self.assertIn("aws_secret_access_key", types)
      self.assertTrue(any(f.secret_type == "password_assignment" for f in findings))
      self.assertTrue(all(isinstance(f, Finding) for f in findings))

   def test_sanitized_fixture_is_clean(self) -> None:
      sanitized_file = FIXTURE_DIR / "sanitized_sample.py"
      findings = list(scan_file(sanitized_file))
      self.assertEqual(findings, [])

   def test_report_writer_creates_valid_json(self) -> None:
      report_path = FIXTURE_DIR / "generated_report.json"
      if report_path.exists():
         report_path.unlink()

      report = write_report(report_path, root=FIXTURE_DIR)

      self.assertTrue(report_path.exists())
      self.assertGreater(report["summary"]["total_findings"], 0)
      self.assertTrue(report["findings"], "report should include structured findings")

      with report_path.open("r", encoding="utf-8") as fh:
         saved = json.load(fh)

      self.assertEqual(saved["summary"]["total_findings"], report["summary"]["total_findings"])
      self.assertEqual(len(saved["findings"]), len(report["findings"]))
      self.assertTrue(all("file" in finding for finding in saved["findings"]))


if __name__ == "__main__":
   unittest.main()
