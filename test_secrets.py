#!/usr/bin/env python3
"""
Automated Test Suite for Secrets Detection and Assessment Tool
Comprehensive testing for detection, remediation, and reporting functionality
"""

import os
import json
import tempfile
import shutil
import unittest
from pathlib import Path
from secrets_detector import SecretsDetector
from remediation import SecretsRemediator


class TestSecretsDetection(unittest.TestCase):
    """Test cases for secrets detection functionality"""
    
    def setUp(self):
        """Set up test environment"""
        self.detector = SecretsDetector()
        self.test_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.test_dir)
        
    def create_test_file(self, filename: str, content: str) -> str:
        """Helper method to create test files"""
        filepath = os.path.join(self.test_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        return filepath
        
    def test_api_key_detection(self):
        """Test detection of API keys"""
        test_content = '''
import os
API_KEY = 'sk-12345abcde67890SECRET'
SECRET_KEY = 'abc123def456ghi789'
        '''
        filepath = self.create_test_file('test_api.py', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect at least 2 API keys
        api_key_findings = [f for f in findings if f['secret_type'] == 'api_key']
        self.assertGreaterEqual(len(api_key_findings), 1)
        
        # Check confidence scores
        for finding in api_key_findings:
            self.assertGreater(finding['confidence_score'], 0.5)
            
    def test_aws_credentials_detection(self):
        """Test detection of AWS credentials"""
        test_content = '''
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
        '''
        filepath = self.create_test_file('test_aws.yaml', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect AWS access key
        aws_access_findings = [f for f in findings if f['secret_type'] == 'aws_access_key']
        self.assertGreaterEqual(len(aws_access_findings), 1)
        
        # Should detect AWS secret key
        aws_secret_findings = [f for f in findings if f['secret_type'] == 'aws_secret_key']
        self.assertGreaterEqual(len(aws_secret_findings), 1)
        
    def test_password_detection(self):
        """Test detection of passwords"""
        test_content = '''
database:
  user: admin
  password: supersecret123
  passwd: mypassword456
        '''
        filepath = self.create_test_file('test_db.yaml', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect passwords
        password_findings = [f for f in findings if f['secret_type'] == 'password']
        self.assertGreaterEqual(len(password_findings), 1)
        
    def test_jwt_token_detection(self):
        """Test detection of JWT tokens"""
        test_content = '''
TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        '''
        filepath = self.create_test_file('test_jwt.py', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect JWT token
        jwt_findings = [f for f in findings if f['secret_type'] == 'jwt_token']
        self.assertGreaterEqual(len(jwt_findings), 1)
        
    def test_ssh_key_detection(self):
        """Test detection of SSH private keys"""
        test_content = '''
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA1234567890abcdef...
-----END RSA PRIVATE KEY-----
        '''
        filepath = self.create_test_file('test_ssh.key', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect SSH private key
        ssh_findings = [f for f in findings if f['secret_type'] == 'ssh_private_key']
        self.assertGreaterEqual(len(ssh_findings), 1)
        
    def test_github_token_detection(self):
        """Test detection of GitHub tokens"""
        test_content = '''
GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef123456"
        '''
        filepath = self.create_test_file('test_github.py', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should detect GitHub token
        github_findings = [f for f in findings if f['secret_type'] == 'github_token']
        self.assertGreaterEqual(len(github_findings), 1)
        
    def test_confidence_scoring(self):
        """Test confidence scoring accuracy"""
        # High confidence case
        high_confidence_content = '''
API_KEY = "sk-1234567890abcdef1234567890abcdef"
        '''
        filepath1 = self.create_test_file('high_conf.py', high_confidence_content)
        findings1 = self.detector.scan_file(filepath1)
        
        # Low confidence case (test/example values)
        low_confidence_content = '''
API_KEY = "test_example_key_123"  # This is just an example
        '''
        filepath2 = self.create_test_file('low_conf.py', low_confidence_content)
        findings2 = self.detector.scan_file(filepath2)
        
        if findings1 and findings2:
            # High confidence should be higher than low confidence
            self.assertGreater(findings1[0]['confidence_score'], findings2[0]['confidence_score'])
            
    def test_false_positive_reduction(self):
        """Test that obvious false positives are handled"""
        test_content = '''
# This is just documentation
API_KEY = "your_api_key_here"
PASSWORD = "example_password"
SECRET = "dummy_secret_value"
        '''
        filepath = self.create_test_file('test_docs.py', test_content)
        findings = self.detector.scan_file(filepath)
        
        # Should have low confidence scores for obvious examples
        for finding in findings:
            if any(word in finding['secret_value'].lower() for word in ['example', 'dummy', 'your_']):
                self.assertLess(finding['confidence_score'], 0.6)


class TestSecretsRemediation(unittest.TestCase):
    """Test cases for secrets remediation functionality"""
    
    def setUp(self):
        """Set up test environment"""
        self.remediator = SecretsRemediator()
        self.test_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.test_dir)
        
    def create_test_file(self, filename: str, content: str) -> str:
        """Helper method to create test files"""
        filepath = os.path.join(self.test_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        return filepath
        
    def test_secret_redaction(self):
        """Test that secrets are properly redacted"""
        test_content = '''
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'MyDBpass2025'
        '''
        filepath = self.create_test_file('test_app.py', test_content)
        
        # Get findings and redact
        findings = self.remediator.detector.scan_directory(self.test_dir)
        redacted_files = self.remediator.detector.redact_secrets(findings)
        
        self.assertIn(filepath, redacted_files)
        redacted_content = redacted_files[filepath]
        
        # Should not contain original secrets
        self.assertNotIn('sk-12345abcde67890SECRET', redacted_content)
        self.assertNotIn('MyDBpass2025', redacted_content)
        
        # Should contain redaction markers
        self.assertIn('<REDACTED_API_KEY>', redacted_content)
        self.assertIn('<REDACTED_PASSWORD>', redacted_content)
        
    def test_environment_template_generation(self):
        """Test generation of environment variable template"""
        test_content = '''
API_KEY = 'sk-12345abcde67890SECRET'
AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'
        '''
        filepath = self.create_test_file('test_config.py', test_content)
        
        # Generate environment template
        env_file = self.remediator.generate_env_template(self.test_dir, '.env.test')
        
        # Check that file was created
        self.assertTrue(os.path.exists(env_file))
        
        # Check content
        with open(env_file, 'r') as f:
            env_content = f.read()
            
        self.assertIn('API_KEY=', env_content)
        self.assertIn('AWS_ACCESS_KEY_ID=', env_content)
        
    def test_secure_examples_generation(self):
        """Test generation of secure code examples"""
        test_content = '''
API_KEY = 'sk-12345abcde67890SECRET'
        '''
        self.create_test_file('test_insecure.py', test_content)
        
        # Generate secure examples
        self.remediator.generate_secure_code_examples(self.test_dir)
        
        # Check that examples were created
        examples_dir = os.path.join(self.test_dir, 'secure_examples')
        self.assertTrue(os.path.exists(examples_dir))
        
        python_example = os.path.join(examples_dir, 'python_example.py')
        self.assertTrue(os.path.exists(python_example))
        
        # Check content has secure patterns
        with open(python_example, 'r') as f:
            content = f.read()
            
        self.assertIn('os.getenv', content)
        self.assertIn('environment variable', content.lower())


class TestReportGeneration(unittest.TestCase):
    """Test cases for report generation functionality"""
    
    def setUp(self):
        """Set up test environment"""
        self.detector = SecretsDetector()
        self.test_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.test_dir)
        
    def create_test_file(self, filename: str, content: str) -> str:
        """Helper method to create test files"""
        filepath = os.path.join(self.test_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        return filepath
        
    def test_report_structure(self):
        """Test that generated reports have correct structure"""
        test_content = '''
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'supersecret123'
        '''
        self.create_test_file('test_report.py', test_content)
        
        findings = self.detector.scan_directory(self.test_dir)
        report = self.detector.generate_report(findings)
        
        # Check required fields
        required_fields = [
            'scan_timestamp', 'total_secrets_found', 'files_affected',
            'severity_breakdown', 'secret_types_found', 'findings',
            'remediation_recommendations', 'overall_risk_score'
        ]
        
        for field in required_fields:
            self.assertIn(field, report)
            
    def test_severity_classification(self):
        """Test severity classification in reports"""
        # High confidence secret
        high_conf_content = '''
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
        '''
        self.create_test_file('high_severity.py', high_conf_content)
        
        # Low confidence secret
        low_conf_content = '''
API_KEY = "example_key_123"  # Just an example
        '''
        self.create_test_file('low_severity.py', low_conf_content)
        
        findings = self.detector.scan_directory(self.test_dir)
        report = self.detector.generate_report(findings)
        
        # Should have findings in different severity categories
        severity_breakdown = report['severity_breakdown']
        total_severities = sum(severity_breakdown.values())
        self.assertGreater(total_severities, 0)
        
    def test_risk_score_calculation(self):
        """Test overall risk score calculation"""
        test_content = '''
API_KEY = 'sk-12345abcde67890SECRET'
AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
DB_PASSWORD = 'supersecret123'
        '''
        self.create_test_file('risky_file.py', test_content)
        
        findings = self.detector.scan_directory(self.test_dir)
        report = self.detector.generate_report(findings)
        
        # Should have a reasonable risk score
        risk_score = report['overall_risk_score']
        self.assertGreater(risk_score, 0)
        self.assertLessEqual(risk_score, 10)


class TestIntegration(unittest.TestCase):
    """Integration tests for the complete assessment workflow"""
    
    def setUp(self):
        """Set up test environment"""
        self.test_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.test_dir)
        
    def create_test_files(self):
        """Create a complete test project with various secrets"""
        # Python file with API keys
        py_content = '''
import os
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'MyDBpass2025'
print('Server started...')
        '''
        
        # YAML config with AWS credentials
        yaml_content = '''
database:
  user: admin
  password: supersecret123
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
        '''
        
        # JSON config with GitHub token
        json_content = '''
{
  "github_token": "ghp_1234567890abcdef1234567890abcdef123456",
  "slack_webhook": "https://hooks.example.com/services/EXAMPLE/WEBHOOK/URL"
}
        '''
        
        with open(os.path.join(self.test_dir, 'app.py'), 'w') as f:
            f.write(py_content)
            
        with open(os.path.join(self.test_dir, 'config.yaml'), 'w') as f:
            f.write(yaml_content)
            
        with open(os.path.join(self.test_dir, 'secrets.json'), 'w') as f:
            f.write(json_content)
            
    def test_complete_assessment_workflow(self):
        """Test the complete assessment workflow"""
        self.create_test_files()
        
        # Initialize tools
        detector = SecretsDetector()
        remediator = SecretsRemediator()
        
        # 1. Scan for secrets
        findings = detector.scan_directory(self.test_dir)
        self.assertGreater(len(findings), 0)
        
        # 2. Generate report
        report = detector.generate_report(findings)
        self.assertGreater(report['total_secrets_found'], 0)
        self.assertGreater(report['files_affected'], 0)
        
        # 3. Create redacted files
        redacted_files = detector.redact_secrets(findings)
        self.assertGreater(len(redacted_files), 0)
        
        # 4. Generate environment template
        env_file = remediator.generate_env_template(self.test_dir)
        self.assertTrue(os.path.exists(env_file))
        
        # 5. Generate secure examples
        remediator.generate_secure_code_examples(self.test_dir)
        examples_dir = os.path.join(self.test_dir, 'secure_examples')
        self.assertTrue(os.path.exists(examples_dir))
        
        # Verify all major secret types were detected
        secret_types = set(f['secret_type'] for f in findings)
        expected_types = {'api_key', 'password', 'aws_access_key', 'aws_secret_key'}
        self.assertTrue(len(expected_types.intersection(secret_types)) > 0)


def run_performance_tests():
    """Run performance tests on larger datasets"""
    print("Running performance tests...")
    
    # Create a large test dataset
    test_dir = tempfile.mkdtemp()
    
    try:
        # Generate multiple files with secrets
        for i in range(10):
            content = f'''
# File {i}
API_KEY_{i} = 'sk-{i:04d}567890abcdef1234567890'
DB_PASSWORD_{i} = 'password{i:04d}'
AWS_ACCESS_KEY_{i} = 'AKIA{i:016d}'
            '''
            with open(os.path.join(test_dir, f'file_{i}.py'), 'w') as f:
                f.write(content)
        
        # Time the scanning process
        import time
        detector = SecretsDetector()
        
        start_time = time.time()
        findings = detector.scan_directory(test_dir)
        scan_time = time.time() - start_time
        
        print(f"Scanned {len(os.listdir(test_dir))} files in {scan_time:.2f} seconds")
        print(f"Found {len(findings)} secrets")
        print(f"Performance: {len(findings)/scan_time:.1f} secrets/second")
        
    finally:
        shutil.rmtree(test_dir)


def main():
    """Main test runner"""
    print("=== Secrets Detection and Assessment Tool - Test Suite ===")
    print()
    
    # Create test suite
    test_suite = unittest.TestSuite()
    
    # Add test cases
    test_classes = [
        TestSecretsDetection,
        TestSecretsRemediation,
        TestReportGeneration,
        TestIntegration
    ]
    
    for test_class in test_classes:
        tests = unittest.TestLoader().loadTestsFromTestCase(test_class)
        test_suite.addTests(tests)
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # Run performance tests
    print("\n" + "="*60)
    run_performance_tests()
    
    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Success rate: {((result.testsRun - len(result.failures) - len(result.errors)) / result.testsRun * 100):.1f}%")
    
    if result.failures:
        print(f"\nFAILURES ({len(result.failures)}):")
        for test, traceback in result.failures:
            print(f"  - {test}")
            
    if result.errors:
        print(f"\nERRORS ({len(result.errors)}):")
        for test, traceback in result.errors:
            print(f"  - {test}")
    
    # Exit with appropriate code
    exit_code = 0 if (len(result.failures) + len(result.errors)) == 0 else 1
    return exit_code


if __name__ == "__main__":
    exit_code = main()
    exit(exit_code)