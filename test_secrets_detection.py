"""
Automated Test Suite for Secrets Detection and Remediation
Tests the accuracy and effectiveness of the cybersecurity scanner
"""

import unittest
import os
import tempfile
import shutil
import json
from unittest.mock import patch
from secrets_scanner import SecretsScanner, SecretType
from remediation import SecretsRemediator

class TestSecretsDetection(unittest.TestCase):
    
    def setUp(self):
        """Set up test environment"""
        self.test_dir = tempfile.mkdtemp()
        self.scanner = SecretsScanner()
        self.remediator = SecretsRemediator()
    
    def tearDown(self):
        """Clean up test environment"""
        shutil.rmtree(self.test_dir, ignore_errors=True)
    
    def create_test_file(self, filename: str, content: str) -> str:
        """Create a test file with given content"""
        file_path = os.path.join(self.test_dir, filename)
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return file_path
    
    def test_api_key_detection(self):
        """Test detection of API keys"""
        test_content = """
import os
API_KEY = 'sk-12345abcde67890SECRET'
OPENAI_KEY = 'sk-proj-abcdefghijklmnopqrstuvwxyz123456'
"""
        file_path = self.create_test_file("test_api.py", test_content)
        detections = self.scanner.scan_file(file_path)
        
        # Should detect 2 API keys
        api_detections = [d for d in detections if d.secret_type == SecretType.API_KEY]
        self.assertEqual(len(api_detections), 2)
        
        # Check confidence scores
        for detection in api_detections:
            self.assertGreater(detection.confidence_score, 0.8)
    
    def test_password_detection(self):
        """Test detection of passwords"""
        test_content = """
DATABASE_PASSWORD = 'MySecurePass2025!'
db_pwd = "admin123password"
user_password = 'temp123'
"""
        file_path = self.create_test_file("test_pwd.py", test_content)
        detections = self.scanner.scan_file(file_path)
        
        # Should detect passwords
        pwd_detections = [d for d in detections if d.secret_type == SecretType.PASSWORD]
        self.assertGreater(len(pwd_detections), 0)
    
    def test_aws_credentials_detection(self):
        """Test detection of AWS credentials"""
        test_content = """
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
"""
        file_path = self.create_test_file("test_aws.yaml", test_content)
        detections = self.scanner.scan_file(file_path)
        
        # Should detect AWS keys
        aws_detections = [d for d in detections if d.secret_type in [SecretType.AWS_ACCESS_KEY, SecretType.AWS_SECRET_KEY]]
        self.assertGreater(len(aws_detections), 0)
    
    def test_false_positive_filtering(self):
        """Test that obvious false positives are filtered out"""
        test_content = """
API_KEY = 'your_api_key_here'
PASSWORD = 'password123'
SECRET = 'example_secret'
TEST_KEY = 'test_dummy_key'
"""
        file_path = self.create_test_file("test_false_positive.py", test_content)
        detections = self.scanner.scan_file(file_path)
        
        # Should filter out obvious false positives
        high_confidence = [d for d in detections if d.confidence_score > 0.7]
        self.assertEqual(len(high_confidence), 0)
    
    def test_entropy_calculation(self):
        """Test entropy calculation for secret validation"""
        # High entropy string (likely real secret)
        high_entropy = "sk-1234567890abcdefghijklmnopqrstuvwxyz"
        high_entropy_score = self.scanner.calculate_entropy(high_entropy)
        
        # Low entropy string (likely fake)
        low_entropy = "password123"
        low_entropy_score = self.scanner.calculate_entropy(low_entropy)
        
        self.assertGreater(high_entropy_score, low_entropy_score)
    
    def test_variable_name_extraction(self):
        """Test extraction of variable names from code"""
        test_line = "API_KEY = 'sk-123456789'"
        var_name = self.scanner._extract_variable_name(test_line)
        self.assertEqual(var_name, "API_KEY")
        
        test_line2 = "  database_password: 'secret123'"
        var_name2 = self.scanner._extract_variable_name(test_line2)
        self.assertEqual(var_name2, "database_password")
    
    def test_directory_scanning(self):
        """Test scanning entire directory"""
        # Create multiple test files
        self.create_test_file("app.py", "API_KEY = 'sk-real123secret'")
        self.create_test_file("config.yaml", "password: secret123")
        self.create_test_file("readme.txt", "No secrets here")
        
        detections = self.scanner.scan_directory(self.test_dir)
        
        # Should detect secrets from Python and YAML files
        self.assertGreater(len(detections), 0)
        
        # Should not scan .txt files by default
        txt_detections = [d for d in detections if d.file_path.endswith('.txt')]
        self.assertEqual(len(txt_detections), 0)

class TestSecretsRemediation(unittest.TestCase):
    
    def setUp(self):
        """Set up test environment"""
        self.test_dir = tempfile.mkdtemp()
        self.scanner = SecretsScanner()
        self.remediator = SecretsRemediator()
    
    def tearDown(self):
        """Clean up test environment"""
        shutil.rmtree(self.test_dir, ignore_errors=True)
    
    def create_test_file(self, filename: str, content: str) -> str:
        """Create a test file with given content"""
        file_path = os.path.join(self.test_dir, filename)
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return file_path
    
    def test_secret_replacement(self):
        """Test replacing secrets with environment variables"""
        test_content = """import requests
API_KEY = 'sk-12345abcde67890SECRET'
response = requests.get(f'https://api.example.com?key={API_KEY}')
"""
        file_path = self.create_test_file("test_app.py", test_content)
        
        # Scan for secrets
        detections = self.scanner.scan_file(file_path)
        
        # Remediate the file
        env_vars = self.remediator.remediate_file(file_path, detections)
        
        # Check that file was modified
        with open(file_path, 'r') as f:
            remediated_content = f.read()
        
        self.assertIn("os.environ.get(", remediated_content)
        self.assertNotIn("sk-12345abcde67890SECRET", remediated_content)
        self.assertGreater(len(env_vars), 0)
    
    def test_backup_creation(self):
        """Test that backup files are created during remediation"""
        test_content = "API_KEY = 'sk-test123'"
        file_path = self.create_test_file("test_backup.py", test_content)
        
        detections = self.scanner.scan_file(file_path)
        self.remediator.remediate_file(file_path, detections)
        
        # Check backup was created
        backup_path = file_path + ".backup"
        self.assertTrue(os.path.exists(backup_path))
        
        # Check backup contains original content
        with open(backup_path, 'r') as f:
            backup_content = f.read()
        self.assertEqual(backup_content, test_content)
    
    def test_env_files_creation(self):
        """Test creation of .env and .env.template files"""
        env_vars = {
            "API_KEY": "sk-**************ET",
            "DB_PASSWORD": "My**********25"
        }
        
        self.remediator.create_env_files(env_vars, self.test_dir)
        
        # Check files were created
        env_template_path = os.path.join(self.test_dir, ".env.template")
        env_file_path = os.path.join(self.test_dir, ".env")
        
        self.assertTrue(os.path.exists(env_template_path))
        self.assertTrue(os.path.exists(env_file_path))
        
        # Check content of template file
        with open(env_template_path, 'r') as f:
            template_content = f.read()
        
        self.assertIn("API_KEY=", template_content)
        self.assertIn("DB_PASSWORD=", template_content)
    
    def test_gitignore_creation(self):
        """Test creation and updating of .gitignore"""
        self.remediator.create_gitignore(self.test_dir)
        
        gitignore_path = os.path.join(self.test_dir, ".gitignore")
        self.assertTrue(os.path.exists(gitignore_path))
        
        with open(gitignore_path, 'r') as f:
            gitignore_content = f.read()
        
        self.assertIn(".env", gitignore_content)
        self.assertIn("*.backup", gitignore_content)
        self.assertIn("*.key", gitignore_content)
    
    def test_import_addition(self):
        """Test adding import os to Python files"""
        test_content = """import requests
API_KEY = 'test'
"""
        file_path = self.create_test_file("test_import.py", test_content)
        
        self.remediator.add_env_import(file_path)
        
        with open(file_path, 'r') as f:
            updated_content = f.read()
        
        self.assertIn("import os", updated_content)

class TestIntegration(unittest.TestCase):
    """Integration tests for the complete workflow"""
    
    def setUp(self):
        """Set up test environment"""
        self.test_dir = tempfile.mkdtemp()
        self.scanner = SecretsScanner()
        self.remediator = SecretsRemediator()
    
    def tearDown(self):
        """Clean up test environment"""
        shutil.rmtree(self.test_dir, ignore_errors=True)
    
    def test_full_workflow(self):
        """Test complete scan, detect, remediate, and report workflow"""
        # Create test files with various secrets
        app_content = """import os
API_KEY = 'sk-12345abcde67890SECRET'
DB_PASSWORD = 'MyDBpass2025'
print('Server started...')
"""
        config_content = """database:
  user: admin
  password: supersecret123
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
"""
        
        app_path = os.path.join(self.test_dir, "app.py")
        config_path = os.path.join(self.test_dir, "config.yaml")
        
        with open(app_path, 'w') as f:
            f.write(app_content)
        with open(config_path, 'w') as f:
            f.write(config_content)
        
        # Step 1: Scan for secrets
        detections = self.scanner.scan_directory(self.test_dir)
        self.assertGreater(len(detections), 0)
        
        # Step 2: Generate security report
        report = self.scanner.generate_report(detections)
        self.assertIn("scan_summary", report)
        self.assertIn("findings", report)
        self.assertGreater(report["scan_summary"]["total_secrets_found"], 0)
        
        # Step 3: Remediate Python files
        python_detections = [d for d in detections if d.file_path.endswith('.py')]
        if python_detections:
            env_vars = self.remediator.remediate_file(app_path, python_detections)
            self.assertGreater(len(env_vars), 0)
        
        # Step 4: Create environment files
        if python_detections:
            self.remediator.create_env_files(env_vars, self.test_dir)
            env_template_path = os.path.join(self.test_dir, ".env.template")
            self.assertTrue(os.path.exists(env_template_path))
        
        # Step 5: Verify secrets were removed
        with open(app_path, 'r') as f:
            remediated_content = f.read()
        
        self.assertNotIn("sk-12345abcde67890SECRET", remediated_content)
        self.assertNotIn("MyDBpass2025", remediated_content)

def run_performance_test():
    """Run performance tests on larger codebases"""
    print("\n🚀 Running Performance Tests...")
    
    # Create a larger test environment
    test_dir = tempfile.mkdtemp()
    scanner = SecretsScanner()
    
    try:
        # Create multiple files with and without secrets
        for i in range(100):
            file_content = f"""
import os
import sys

# File {i}
def process_data():
    data = "some processing here"
    return data

if __name__ == "__main__":
    process_data()
"""
            # Add secrets to some files
            if i % 10 == 0:
                file_content += f"\nAPI_KEY = 'sk-secret{i:03d}abcdefghijk'\n"
            
            file_path = os.path.join(test_dir, f"file_{i:03d}.py")
            with open(file_path, 'w') as f:
                f.write(file_content)
        
        # Measure scanning performance
        import time
        start_time = time.time()
        detections = scanner.scan_directory(test_dir)
        scan_time = time.time() - start_time
        
        print(f"   📊 Scanned 100 files in {scan_time:.2f} seconds")
        print(f"   🔍 Found {len(detections)} secrets")
        print(f"   ⚡ Performance: {100/scan_time:.1f} files/second")
        
        # Verify we found the expected number of secrets (10)
        expected_secrets = 10
        assert len(detections) == expected_secrets, f"Expected {expected_secrets} secrets, found {len(detections)}"
        
        print("   ✅ Performance test passed!")
        
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)

if __name__ == "__main__":
    print("🔒 Running Cybersecurity Secrets Scanner Tests")
    print("=" * 50)
    
    # Run unit tests
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test classes
    suite.addTests(loader.loadTestsFromTestCase(TestSecretsDetection))
    suite.addTests(loader.loadTestsFromTestCase(TestSecretsRemediation))
    suite.addTests(loader.loadTestsFromTestCase(TestIntegration))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Run performance tests
    if result.wasSuccessful():
        run_performance_test()
    
    # Print summary
    print("\n" + "=" * 50)
    if result.wasSuccessful():
        print("✅ All tests passed! The secrets scanner is working correctly.")
    else:
        print("❌ Some tests failed. Please check the output above.")
        print(f"   Failures: {len(result.failures)}")
        print(f"   Errors: {len(result.errors)}")
    
    print(f"   Tests run: {result.testsRun}")
    print("=" * 50)