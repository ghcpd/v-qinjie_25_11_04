# Cybersecurity Secrets Detection and Remediation Tool

A comprehensive Python-based tool for detecting, redacting, and reporting on exposed secrets in software codebases. This tool helps cybersecurity engineers assess and mitigate the risk of hard-coded credentials, API keys, private keys, and other sensitive information.

## 🚀 Features

- **Multi-format Detection**: Supports Python, YAML, JSON, JavaScript, Java, Go, and more
- **Advanced Pattern Recognition**: Uses regex patterns and entropy analysis to detect various secret types
- **Confidence Scoring**: Provides confidence levels for detected secrets to reduce false positives
- **Automatic Redaction**: Safely replaces secrets with placeholders while preserving file structure
- **Comprehensive Reporting**: Generates detailed JSON reports with remediation recommendations
- **Test Suite**: Includes automated tests to verify detection accuracy
- **Docker Support**: Containerized environment for consistent execution
- **One-Click Validation**: Automated testing and validation scripts

## 🔍 Supported Secret Types

- **API Keys**: OpenAI, Google API, generic API keys
- **AWS Credentials**: Access keys and secret access keys  
- **Passwords**: Database passwords, application passwords
- **Private Keys**: RSA, OpenSSH private keys
- **JWT Tokens**: JSON Web Tokens
- **GitHub Tokens**: Personal access tokens
- **Database URLs**: Connection strings with credentials
- **Slack Tokens**: Slack API tokens
- **High Entropy Strings**: Automatically detects likely secrets based on randomness

## 📋 Requirements

- Python 3.7+
- PyYAML >= 6.0
- regex >= 2023.0.0

## 🛠️ Installation

### Option 1: Quick Setup (Recommended)

```bash
# Clone or download the project
# Run the setup script
chmod +x setup.sh
./setup.sh
```

### Option 2: Manual Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Create output directories
mkdir -p redacted reports test_results
```

### Option 3: Docker

```bash
# Build the container
docker build -t secrets-detector .

# Run the scanner
docker run -v $(pwd):/app secrets-detector
```

## 🚀 Quick Start

### One-Click Automated Validation

Run the complete test suite and validation:

**Windows (PowerShell):**
```powershell
.\run_test.ps1
```

**Linux/macOS:**
```bash
chmod +x run_test.sh
./run_test.sh
```

### Manual Usage

**Basic scan:**
```bash
python secrets_detector.py --scan-path /path/to/project
```

**Scan with redaction and reporting:**
```bash
python secrets_detector.py --scan-path . --redact --report security_report.json
```

**Advanced options:**
```bash
python secrets_detector.py \
  --scan-path /path/to/project \
  --redact \
  --output-dir cleaned_files \
  --report detailed_report.json \
  --min-confidence 0.8
```

## 📊 Output Examples

### Security Report (JSON)
```json
{
  "scan_timestamp": "2025-11-04T10:30:00",
  "scan_path": "/path/to/project",
  "summary": {
    "total_files_scanned": 25,
    "total_secrets_found": 8,
    "high_confidence_secrets": 6,
    "secret_types_found": ["api_key", "password", "aws_access_key"]
  },
  "findings": [
    {
      "file_path": "app.py",
      "line_number": 3,
      "line_content": "API_KEY = 'sk-12345abcde67890SECRET'",
      "secret_type": "api_key",
      "confidence_score": 0.95,
      "start_pos": 10,
      "end_pos": 35
    }
  ],
  "recommendations": [
    "Use environment variables for all sensitive configuration values",
    "Implement a secure secret management system"
  ]
}
```

### Console Output
```
🔍 Starting secrets detection scan...
✅ Scan complete! Found 8 secrets with confidence >= 0.5
📊 Security report saved to security_report.json
🔒 Redacted files saved to redacted/

==================================================
SECURITY SCAN SUMMARY
==================================================
Files scanned: 25
Secrets found: 8
High confidence: 6
Secret types: api_key, password, aws_access_key

⚠️  CRITICAL: Secrets detected in your codebase!
Please review the security report and take immediate action.
```

## 🧪 Testing

### Run All Tests
```bash
python test_secrets_detector.py
```

### Test Categories
- **Detection Tests**: Verify pattern recognition accuracy
- **Redaction Tests**: Ensure secrets are properly masked
- **Report Tests**: Validate report structure and content
- **Integration Tests**: End-to-end workflow validation

## 🔧 Configuration

### Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--scan-path` | Directory or file to scan | `.` |
| `--redact` | Create redacted versions of files | `False` |
| `--output-dir` | Directory for redacted files | `redacted` |
| `--report` | Output file for security report | `security_report.json` |
| `--min-confidence` | Minimum confidence threshold | `0.5` |

### File Extensions Scanned
`.py`, `.yaml`, `.yml`, `.json`, `.env`, `.txt`, `.md`, `.js`, `.ts`, `.java`, `.go`

### Excluded Directories
`.git`, `__pycache__`, `node_modules`, `.venv`, `venv`

## 🔒 Security Best Practices

### Immediate Actions (If Secrets Found)
1. **Revoke exposed credentials immediately**
2. **Remove secrets from version control history**
3. **Rotate all affected API keys and passwords**
4. **Update applications to use environment variables**

### Prevention Strategies
1. **Use environment variables** for all sensitive data
2. **Implement secret management systems** (HashiCorp Vault, AWS Secrets Manager)
3. **Add `.env` files to `.gitignore`**
4. **Set up pre-commit hooks** for secret scanning
5. **Regular security audits** and automated scanning in CI/CD

## 📁 Project Structure

```
cybersecurity-secrets-detector/
├── secrets_detector.py      # Main detection engine
├── test_secrets_detector.py # Comprehensive test suite
├── run_test.ps1            # Windows PowerShell automation script
├── run_test.sh             # Linux/macOS automation script
├── setup.sh                # Environment setup script
├── requirements.txt        # Python dependencies
├── Dockerfile             # Container configuration
├── app.py                 # Sample file with secrets (for testing)
├── config.yaml            # Sample config with secrets (for testing)
├── input.json             # Test data specification
├── redacted/              # Output directory for cleaned files
├── reports/               # Output directory for security reports
└── README.md              # This file
```

## 🐳 Docker Usage

```bash
# Build the image
docker build -t secrets-detector .

# Run scan on current directory
docker run -v $(pwd):/app secrets-detector

# Run with custom options
docker run -v /path/to/project:/app secrets-detector \
  python secrets_detector.py --scan-path /app --redact --report /app/reports/report.json
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Troubleshooting

### Common Issues

**"Python not found"**
- Ensure Python 3.7+ is installed and in your PATH
- Try using `python3` instead of `python`

**"ModuleNotFoundError"**
- Run `pip install -r requirements.txt`
- Ensure you're in the correct directory

**"Permission denied"**
- Make scripts executable: `chmod +x run_test.sh setup.sh`
- On Windows, run PowerShell as Administrator

**"No secrets detected" (when you expect some)**
- Lower the confidence threshold: `--min-confidence 0.3`
- Check if files are in supported formats
- Verify file paths are correct

### Getting Help

1. Check the console output for detailed error messages
2. Run tests with verbose output: `./run_test.sh --verbose`
3. Review the generated security report for insights
4. Check file permissions and Python environment

## 🎯 Use Cases

- **Pre-commit validation** in development workflows
- **CI/CD pipeline integration** for automated security scanning
- **Security audits** of existing codebases
- **Compliance verification** for security standards
- **Developer training** on secure coding practices

---

**⚠️ Important**: This tool is designed to help identify potential security issues. Always review findings manually and follow your organization's security policies when handling sensitive data.