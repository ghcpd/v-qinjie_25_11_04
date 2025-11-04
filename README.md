# 🔒 Cybersecurity Secrets Scanner

A comprehensive cybersecurity tool for detecting, remediating, and preventing secrets exposure in software codebases. This scanner identifies hardcoded credentials, API keys, passwords, and other sensitive information that should not appear in plaintext.

## 🎯 Features

- **🔍 Advanced Detection**: Detects various types of secrets including:
  - API Keys (OpenAI, AWS, GitHub, etc.)
  - Passwords and database credentials
  - AWS Access Keys and Secret Keys
  - Private keys and certificates
  - JWT tokens
  - Database connection strings
  - Generic high-entropy secrets

- **🔧 Automatic Remediation**: 
  - Replaces hardcoded secrets with environment variables
  - Creates `.env` templates and configuration files
  - Generates secure `.gitignore` patterns
  - Creates backup files before modification

- **📊 Comprehensive Reporting**:
  - JSON-formatted security reports
  - Confidence scoring for detections
  - Remediation recommendations
  - File and line number tracking

- **🧪 Automated Testing**:
  - Unit tests for detection accuracy
  - Integration tests for full workflow
  - Performance testing capabilities
  - False positive filtering validation

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip package manager

### Installation

1. **Clone or download the scanner**:
   ```bash
   git clone <repository-url>
   cd cybersecurity-secrets-scanner
   ```

2. **Set up the environment**:
   
   **Linux/macOS**:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```
   
   **Windows**:
   ```cmd
   setup.bat
   ```

3. **Activate the virtual environment**:
   
   **Linux/macOS**:
   ```bash
   source venv/bin/activate
   ```
   
   **Windows**:
   ```cmd
   venv\Scripts\activate.bat
   ```

### Basic Usage

1. **Scan for secrets**:
   ```bash
   python main.py --scan .
   ```

2. **Scan and automatically fix secrets**:
   ```bash
   python main.py --scan . --remediate
   ```

3. **Generate a security report**:
   ```bash
   python main.py --scan . --report
   ```

4. **Scan specific file types**:
   ```bash
   python main.py --scan . --extensions .py .yaml .json
   ```

## 🔧 Command Line Options

```bash
python main.py [OPTIONS]

Required Arguments:
  --scan PATH              Path to scan for secrets (file or directory)

Optional Arguments:
  --remediate             Automatically remediate detected secrets
  --report                Generate detailed security report
  --extensions EXT [EXT...]  File extensions to scan (default: .py .yaml .yml .json .env .conf)
  --output FILE           Output file for security report (default: output.json)
  --no-banner             Suppress banner display
  --help                  Show help message
```

## 📋 Examples

### Example 1: Basic Scanning

```bash
# Scan current directory
python main.py --scan .

# Output:
# 🔍 Scanning for secrets in: .
# ✅ Scan completed. Found 3 potential secrets.
# 
# ⚠️  SECURITY ALERT: 3 secrets detected!
# 
# 📄 File: ./app.py
#    ├─ Line 2: API Key
#    │  Confidence: 0.95
#    │  Variable: API_KEY
#    │  Secret: sk-***************ET
#    └─ Context: API_KEY = 'sk-12345abcde67890SECRET'
```

### Example 2: Remediation

```bash
# Scan and fix secrets automatically
python main.py --scan . --remediate

# Output:
# 🔧 Starting remediation of 3 secrets...
#    🔄 Remediating ./app.py...
# ✅ Added 'import os' to ./app.py
# ✅ Remediated ./app.py
# ✅ Created .env.template
# ✅ Created .env
# ✅ Updated .gitignore with 8 new patterns
# 
# ✅ Remediation completed!
#    📝 1 files modified
#    🔑 2 environment variables created
```

### Example 3: Security Report

The scanner generates comprehensive JSON reports:

```json
{
  "scan_summary": {
    "total_files_scanned": 2,
    "total_secrets_found": 3,
    "high_confidence_secrets": 2,
    "secret_types_found": ["API Key", "Password", "AWS Access Key"]
  },
  "findings": [
    {
      "file_path": "./app.py",
      "line_number": 2,
      "secret_type": "API Key",
      "confidence_score": 0.95,
      "variable_name": "API_KEY",
      "context": "API_KEY = 'sk-12345abcde67890SECRET'",
      "remediation": "Replace with os.environ.get('API_KEY_API_KEY')"
    }
  ],
  "remediation_recommendations": [
    "Replace hardcoded secrets with environment variables",
    "Use a secrets management system",
    "Implement secret scanning in CI/CD pipelines"
  ]
}
```

## 🧪 Testing

### Run All Tests

**Linux/macOS**:
```bash
chmod +x run_test.sh
./run_test.sh
```

**Windows**:
```cmd
run_test.bat
```

### Manual Testing

```bash
# Run unit tests
python test_secrets_detection.py

# Test specific functionality
python main.py --scan test_file.py --remediate
```

## 🐳 Docker Support

### Build and Run with Docker

```bash
# Build the image
docker build -t secrets-scanner .

# Run the scanner
docker run --rm -v $(pwd):/app secrets-scanner

# Run with custom command
docker run --rm -v $(pwd):/app secrets-scanner python main.py --scan . --report
```

## 🔍 Supported Secret Types

| Secret Type | Detection Patterns | Confidence |
|-------------|-------------------|------------|
| **API Keys** | `sk-*`, `AKIA*`, `xoxb-*` | High (0.9-0.95) |
| **Passwords** | Various password patterns | Medium-High (0.8-0.9) |
| **AWS Keys** | AWS access/secret keys | High (0.9-0.95) |
| **Private Keys** | PEM format, RSA keys | Very High (0.98) |
| **JWT Tokens** | `eyJ*` patterns | High (0.9) |
| **Database URLs** | Connection strings | High (0.95) |
| **Generic Secrets** | High entropy strings | Medium (0.7) |

## 🛡️ Security Best Practices

### After Running the Scanner

1. **Review Generated Files**:
   - Check `.env.template` for masked secrets
   - Update `.env` with actual secret values
   - Verify `.gitignore` includes sensitive files

2. **Environment Setup**:
   ```bash
   # Copy template and add real values
   cp .env.template .env
   # Edit .env with your actual secrets
   ```

3. **Application Updates**:
   - Ensure your application loads environment variables
   - Test functionality with new configuration
   - Update deployment scripts and CI/CD

4. **Security Actions**:
   - Rotate any exposed secrets immediately
   - Add secret scanning to CI/CD pipelines
   - Review access controls and permissions

### CI/CD Integration

Add to your pipeline:

```yaml
# GitHub Actions example
- name: Scan for secrets
  run: |
    python main.py --scan . --report
    if [ $? -eq 1 ]; then
      echo "Secrets detected! Check output.json"
      exit 1
    fi
```

## 📁 Project Structure

```
cybersecurity-secrets-scanner/
├── main.py                    # Main application entry point
├── secrets_scanner.py         # Core detection engine
├── remediation.py            # Automatic remediation system
├── test_secrets_detection.py # Comprehensive test suite
├── requirements.txt          # Python dependencies
├── Dockerfile               # Container configuration
├── setup.sh / setup.bat     # Environment setup scripts
├── run_test.sh / run_test.bat # One-click test runners
├── README.md                # This documentation
├── app.py                   # Sample vulnerable file
├── config.yaml              # Sample configuration file
└── input.json               # Test specification file
```

## 🔧 Configuration

### Custom Detection Patterns

Extend the scanner by modifying `secrets_scanner.py`:

```python
# Add new secret type
class SecretType(Enum):
    CUSTOM_TOKEN = "Custom Token"

# Add detection pattern
SecretType.CUSTOM_TOKEN: [
    (r'(?i)custom[_-]?token\s*[=:]\s*[\'\"](ct_[a-zA-Z0-9]{32})[\'\"](.*)', 0.90),
]
```

### Environment Variables

The scanner respects these environment variables:

- `SCANNER_CONFIDENCE_THRESHOLD`: Minimum confidence for reporting (default: 0.7)
- `SCANNER_MAX_FILE_SIZE`: Maximum file size to scan in bytes
- `SCANNER_EXCLUDE_PATTERNS`: Comma-separated patterns to exclude

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚠️ Disclaimer

This tool is designed to help identify potential security issues. Always review findings manually and follow your organization's security policies. The scanner may produce false positives or miss certain types of secrets.

## 📞 Support

For issues, questions, or contributions:

1. Check the existing issues
2. Run the test suite to verify functionality
3. Review the documentation and examples
4. Create a detailed issue report if needed

---

**🔒 Stay Secure! Remember: The best secret is the one that's properly managed.**