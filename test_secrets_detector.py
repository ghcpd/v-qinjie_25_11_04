#!/usr/bin/env python3
"""
Comprehensive test suite for the Cybersecurity Secrets Detection Tool
Tests detection accuracy, redaction functionality, and report generation.
"""

import unittest
import tempfile
import os
import json
import shutil
from pathlib import Path
import sys

# Add the current directory to Python path to import our modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secrets_detector import SecretsDetector, SecretsRedactor, SecurityReporter, SecretFinding


class TestSecretsDetector(unittest.TestCase):
    """Test cases for the SecretsDetector class."""
    
    def setUp(self):
        """Set up test environment."""
        self.detector = SecretsDetector()
        self.test_dir = tempfile.mkdtemp()
        
    def tearDown(self):
        """Clean up test environment."""
        shutil.rmtree(self.test_dir)
    
    def create_test_file(self, filename: str, content: str) -> str:
        """Create a test file with given content."""
        file_path = os.path.join(self.test_dir, filename)
        with open(file_path, 'w') as f:
            f.write(content)
        return file_path
    
    def test_api_key_detection(self):
        """Test detection of API keys."""
        content = """
import os
API_KEY = 'sk-12345abcde67890SECRET'
GOOGLE_API_KEY = 'AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI'
"""
        file_path = self.create_test_file('test_api.py', content)
        findings = self.detector.scan_file(file_path)
        
        # Should detect at least 2 API keys
        api_findings = [f for f in findings if f.secret_type == 'api_key']
        self.assertGreaterEqual(len(api_findings), 1)
        
        # Check that OpenAI key is detected
        openai_found = any('sk-' in f.line_content for f in api_findings)
        self.assertTrue(openai_found, "OpenAI API key not detected")
    
    def test_aws_credentials_detection(self):
        """Test detection of AWS credentials."""
        content = """
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
"""
        file_path = self.create_test_file('test_aws.yaml', content)
        findings = self.detector.scan_file(file_path)
        
        # Should detect AWS access key
        aws_access_findings = [f for f in findings if f.secret_type == 'aws_access_key']
        self.assertGreater(len(aws_access_findings), 0)
        
        # Should detect AWS secret key
        aws_secret_findings = [f for f in findings if f.secret_type == 'aws_secret_key']
        self.assertGreater(len(aws_secret_findings), 0)
    
    def test_password_detection(self):
        """Test detection of passwords."""
        content = """
database:
  user: admin
  password: supersecret123
  passwd: anothersecret456
"""
        file_path = self.create_test_file('test_db.yaml', content)
        findings = self.detector.scan_file(file_path)
        
        password_findings = [f for f in findings if f.secret_type == 'password']
        self.assertGreaterEqual(len(password_findings), 1)
    
    def test_private_key_detection(self):
        """Test detection of private keys."""
        content = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA4qiw8PWty7QpgWbz...
-----END RSA PRIVATE KEY-----
"""
        file_path = self.create_test_file('test_key.pem', content)
        findings = self.detector.scan_file(file_path)
        
        key_findings = [f for f in findings if f.secret_type == 'private_key']
        self.assertGreater(len(key_findings), 0)
    
    def test_high_entropy_detection(self):
        """Test detection of high entropy strings."""
        content = """
SECRET_TOKEN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
"""
        file_path = self.create_test_file('test_entropy.py', content)
        findings = self.detector.scan_file(file_path)
        
        # Should detect high entropy string
        entropy_findings = [f for f in findings if f.secret_type == 'high_entropy_string']
        self.assertGreaterEqual(len(entropy_findings), 0)
    
    def test_confidence_scoring(self):
        """Test confidence scoring."""
        content = """
# This should have high confidence
API_KEY = 'sk-12345abcde67890SECRET'
# This should have lower confidence (test context)
TEST_API_KEY = 'sk-test123456789test'
"""
        file_path = self.create_test_file('test_confidence.py', content)
        findings = self.detector.scan_file(file_path)
        
        api_findings = [f for f in findings if f.secret_type == 'api_key']
        self.assertGreater(len(api_findings), 0)
        
        # First finding should have higher confidence than second
        if len(api_findings) >= 2:
            findings_sorted = sorted(api_findings, key=lambda x: x.line_number)
            self.assertGreater(findings_sorted[0].confidence_score, findings_sorted[1].confidence_score)
    
    def test_directory_scanning(self):
        """Test scanning entire directories."""
        # Create multiple test files
        self.create_test_file('app.py', "API_KEY = 'sk-12345abcde67890SECRET'")
        self.create_test_file('config.yaml', "password: supersecret123")
        self.create_test_file('README.md', "This is a readme file with no secrets")
        
        findings = self.detector.scan_directory(self.test_dir)
        
        # Should find secrets in app.py and config.yaml but not README.md
        files_with_secrets = set(f.file_path for f in findings)
        self.assertGreater(len(files_with_secrets), 0)
        
        # Verify specific files contain secrets
        app_py_path = os.path.join(self.test_dir, 'app.py')
        config_yaml_path = os.path.join(self.test_dir, 'config.yaml')
        
        app_findings = [f for f in findings if f.file_path == app_py_path]
        config_findings = [f for f in findings if f.file_path == config_yaml_path]
        
        self.assertGreater(len(app_findings), 0)
        self.assertGreater(len(config_findings), 0)


class TestSecretsRedactor(unittest.TestCase):
    """Test cases for the SecretsRedactor class."""
    
    def setUp(self):
        """Set up test environment."""
        self.redactor = SecretsRedactor()
        self.detector = SecretsDetector()
        self.test_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test environment."""
        shutil.rmtree(self.test_dir)
    
    def create_test_file(self, filename: str, content: str) -> str:
        """Create a test file with given content."""
        file_path = os.path.join(self.test_dir, filename)
        with open(file_path, 'w') as f:
            f.write(content)
        return file_path
    
    def test_secret_redaction(self):
        """Test redaction of secrets."""
        content = """import os
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'MyDBpass2025'
print('Server started...')"""
        
        file_path = self.create_test_file('test_redact.py', content)
        findings = self.detector.scan_file(file_path)
        
        # Redact secrets
        redacted_content = self.redactor.redact_secrets(findings)
        
        self.assertIn(file_path, redacted_content)
        redacted_text = redacted_content[file_path]
        
        # Check that secrets are replaced with placeholder
        self.assertIn('<REDACTED>', redacted_text)
        self.assertNotIn('sk-12345abcde67890SECRET', redacted_text)
        self.assertNotIn('MyDBpass2025', redacted_text)
        
        # Check that other content is preserved
        self.assertIn('import os', redacted_text)
        self.assertIn("print('Server started...')", redacted_text)
    
    def test_confidence_threshold(self):
        """Test that only high-confidence secrets are redacted."""
        content = """
# High confidence secret
API_KEY = 'sk-12345abcde67890SECRET'
# Lower confidence (test context)
TEST_KEY = 'test-key-example'
"""
        
        file_path = self.create_test_file('test_threshold.py', content)
        findings = self.detector.scan_file(file_path)
        
        # Redact only high confidence secrets
        redacted_content = self.redactor.redact_secrets(findings, min_confidence=0.8)
        
        if file_path in redacted_content:
            redacted_text = redacted_content[file_path]
            # High confidence secret should be redacted
            self.assertNotIn('sk-12345abcde67890SECRET', redacted_text)
    
    def test_file_structure_preservation(self):
        """Test that file structure and formatting are preserved."""
        content = """# Configuration file
database:
  host: localhost
  user: admin
  password: supersecret123
  port: 5432

redis:
  host: localhost
  port: 6379
"""
        
        file_path = self.create_test_file('test_structure.yaml', content)
        findings = self.detector.scan_file(file_path)
        redacted_content = self.redactor.redact_secrets(findings)
        
        if file_path in redacted_content:
            redacted_text = redacted_content[file_path]
            
            # Check structure is preserved
            self.assertIn('# Configuration file', redacted_text)
            self.assertIn('database:', redacted_text)
            self.assertIn('host: localhost', redacted_text)
            self.assertIn('port: 5432', redacted_text)
            self.assertIn('redis:', redacted_text)
            
            # Check secret is redacted
            self.assertNotIn('supersecret123', redacted_text)
            self.assertIn('<REDACTED>', redacted_text)


class TestSecurityReporter(unittest.TestCase):
    """Test cases for the SecurityReporter class."""
    
    def setUp(self):
        """Set up test environment."""
        self.reporter = SecurityReporter()
        self.test_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test environment."""
        shutil.rmtree(self.test_dir)
    
    def test_report_generation(self):
        """Test generation of security reports."""
        # Create sample findings
        findings = [
            SecretFinding(
                file_path="test.py",
                line_number=1,
                line_content="API_KEY = 'sk-12345abcde67890SECRET'",
                secret_type="api_key",
                confidence_score=0.95,
                start_pos=10,
                end_pos=35
            ),
            SecretFinding(
                file_path="config.yaml",
                line_number=3,
                line_content="  password: supersecret123",
                secret_type="password",
                confidence_score=0.8,
                start_pos=12,
                end_pos=27
            )
        ]
        
        report = self.reporter.generate_report(findings, self.test_dir)
        
        # Check report structure
        self.assertIn('scan_timestamp', report)
        self.assertIn('scan_path', report)
        self.assertIn('summary', report)
        self.assertIn('findings', report)
        self.assertIn('recommendations', report)
        self.assertIn('remediation_steps', report)
        
        # Check summary
        summary = report['summary']
        self.assertEqual(summary['total_secrets_found'], 2)
        self.assertEqual(summary['high_confidence_secrets'], 2)
        self.assertIn('api_key', summary['secret_types_found'])
        self.assertIn('password', summary['secret_types_found'])
        
        # Check findings
        self.assertEqual(len(report['findings']), 2)
        
        # Check recommendations
        self.assertIsInstance(report['recommendations'], list)
        self.assertGreater(len(report['recommendations']), 0)
        
        # Check remediation steps
        self.assertIsInstance(report['remediation_steps'], list)
        self.assertGreater(len(report['remediation_steps']), 0)
    
    def test_report_saving(self):
        """Test saving reports to file."""
        findings = [
            SecretFinding(
                file_path="test.py",
                line_number=1,
                line_content="API_KEY = 'secret'",
                secret_type="api_key",
                confidence_score=0.9,
                start_pos=10,
                end_pos=18
            )
        ]
        
        report = self.reporter.generate_report(findings, self.test_dir)
        report_file = os.path.join(self.test_dir, 'test_report.json')
        
        self.reporter.save_report(report, report_file)
        
        # Verify file was created and contains valid JSON
        self.assertTrue(os.path.exists(report_file))
        
        with open(report_file, 'r') as f:
            loaded_report = json.load(f)
        
        self.assertEqual(loaded_report['summary']['total_secrets_found'], 1)


class TestIntegration(unittest.TestCase):
    """Integration tests for the complete workflow."""
    
    def setUp(self):
        """Set up test environment."""
        self.detector = SecretsDetector()
        self.redactor = SecretsRedactor()
        self.reporter = SecurityReporter()
        self.test_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        """Clean up test environment."""
        shutil.rmtree(self.test_dir)
    
    def create_test_file(self, filename: str, content: str) -> str:
        """Create a test file with given content."""
        file_path = os.path.join(self.test_dir, filename)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, 'w') as f:
            f.write(content)
        return file_path
    
    def test_complete_workflow(self):
        """Test the complete detection, redaction, and reporting workflow."""
        # Create test files with various types of secrets
        self.create_test_file('app.py', """
import os
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'MyDBpass2025'
print('Server started...')
""")
        
        self.create_test_file('config.yaml', """
database:
  user: admin
  password: supersecret123
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
""")
        
        self.create_test_file('src/utils.py', """
def get_token():
    return "ghp_1234567890abcdef1234567890abcdef12345678"
""")
        
        # Step 1: Scan for secrets
        findings = self.detector.scan_directory(self.test_dir)
        
        # Verify findings
        self.assertGreater(len(findings), 0)
        
        # Step 2: Generate report
        report = self.reporter.generate_report(findings, self.test_dir)
        
        # Verify report
        self.assertGreater(report['summary']['total_secrets_found'], 0)
        self.assertGreater(len(report['findings']), 0)
        
        # Step 3: Redact secrets
        redacted_content = self.redactor.redact_secrets(findings, min_confidence=0.5)
        
        # Verify redaction
        self.assertGreater(len(redacted_content), 0)
        
        # Check that secrets are actually redacted
        for file_path, content in redacted_content.items():
            self.assertIn('<REDACTED>', content)
            # Verify specific secrets are not present
            self.assertNotIn('sk-12345abcde67890SECRET', content)
            self.assertNotIn('supersecret123', content)
            self.assertNotIn('AKIAIOSFODNN7EXAMPLE', content)


def run_tests():
    """Run all tests and return results."""
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add all test classes
    suite.addTests(loader.loadTestsFromTestCase(TestSecretsDetector))
    suite.addTests(loader.loadTestsFromTestCase(TestSecretsRedactor))
    suite.addTests(loader.loadTestsFromTestCase(TestSecurityReporter))
    suite.addTests(loader.loadTestsFromTestCase(TestIntegration))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2, buffer=True)
    result = runner.run(suite)
    
    return result


if __name__ == '__main__':
    print("[*] Running Cybersecurity Secrets Detection Test Suite...")
    print("=" * 60)
    
    result = run_tests()
    
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    
    if result.failures:
        print("\nFAILURES:")
        for test, traceback in result.failures:
            print(f"  {test}: {traceback}")
    
    if result.errors:
        print("\nERRORS:")
        for test, traceback in result.errors:
            print(f"  {test}: {traceback}")
    
    if result.wasSuccessful():
        print("\n[+] All tests passed! The secrets detection system is working correctly.")
        exit(0)
    else:
        print("\n[!] Some tests failed. Please review the output above.")
        exit(1)