#!/bin/bash

# Cybersecurity Secrets Detection - One-Click Automated Validation Script
# This script runs the complete secrets detection workflow

set -e  # Exit on any error

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Function to print colored output
print_color() {
    printf "${1}${2}${NC}\n"
}

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

print_color $CYAN "🚀 Cybersecurity Secrets Detection - Automated Validation"
print_color $CYAN "================================================================"

# Check if Python is available
if ! command_exists python3; then
    print_color $RED "❌ Python 3 is not installed or not in PATH"
    print_color $YELLOW "Please install Python 3.7+ and ensure it's in your PATH"
    exit 1
fi

# Get Python version
python_version=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
print_color $GREEN "✅ Python $python_version detected"

# Check if we're in the correct directory
if [ ! -f "secrets_detector.py" ]; then
    print_color $RED "❌ secrets_detector.py not found. Please run this script from the project directory."
    exit 1
fi

# Parse command line arguments
SKIP_SETUP=false
VERBOSE=false
SCAN_PATH="."

while [[ $# -gt 0 ]]; do
    case $1 in
        --skip-setup)
            SKIP_SETUP=true
            shift
            ;;
        --verbose)
            VERBOSE=true
            shift
            ;;
        --scan-path)
            SCAN_PATH="$2"
            shift 2
            ;;
        *)
            echo "Unknown option $1"
            exit 1
            ;;
    esac
done

# Environment Setup
if [ "$SKIP_SETUP" = false ]; then
    print_color $YELLOW "\n🔧 Setting up environment..."
    
    # Install dependencies
    print_color $NC "📥 Installing dependencies..."
    if python3 -m pip install --upgrade pip >/dev/null 2>&1 && python3 -m pip install -r requirements.txt >/dev/null 2>&1; then
        print_color $GREEN "✅ Dependencies installed successfully"
    else
        print_color $RED "❌ Failed to install dependencies"
        exit 1
    fi
    
    # Create output directories
    print_color $NC "📁 Creating output directories..."
    mkdir -p redacted reports test_results
    print_color $GREEN "✅ Output directories created"
fi

# Run Test Suite
print_color $YELLOW "\n🧪 Running automated test suite..."
if [ "$VERBOSE" = true ]; then
    python3 test_secrets_detector.py
    test_exit_code=$?
else
    python3 test_secrets_detector.py >/dev/null 2>&1
    test_exit_code=$?
fi

if [ $test_exit_code -eq 0 ]; then
    print_color $GREEN "✅ All tests passed!"
else
    print_color $RED "❌ Some tests failed. Check output above for details."
    if [ "$VERBOSE" = false ]; then
        print_color $YELLOW "Run with --verbose flag to see detailed test output."
    fi
fi

# Run Secrets Detection on Sample Files
print_color $YELLOW "\n🔍 Running secrets detection on sample files..."

if [ "$VERBOSE" = true ]; then
    python3 secrets_detector.py --scan-path "$SCAN_PATH" --redact --output-dir "redacted" --report "reports/security_report.json" --min-confidence 0.5
    scan_exit_code=$?
else
    python3 secrets_detector.py --scan-path "$SCAN_PATH" --redact --output-dir "redacted" --report "reports/security_report.json" --min-confidence 0.5 >/dev/null 2>&1
    scan_exit_code=$?
fi

print_color $GREEN "✅ Secrets detection completed"

# Check if report was generated
if [ -f "reports/security_report.json" ]; then
    print_color $GREEN "✅ Security report generated: reports/security_report.json"
    
    # Read and display report summary using Python
    python3 << 'EOF'
import json
try:
    with open("reports/security_report.json", 'r') as f:
        report = json.load(f)
    
    print("\n📊 SCAN RESULTS SUMMARY")
    print("========================")
    print(f"Files scanned: {report['summary']['total_files_scanned']}")
    print(f"Secrets found: {report['summary']['total_secrets_found']}")
    print(f"High confidence: {report['summary']['high_confidence_secrets']}")
    print(f"Secret types: {', '.join(report['summary']['secret_types_found'])}")
    
    if report['summary']['total_secrets_found'] > 0:
        print("\n⚠️  SECURITY ALERT: Secrets detected in codebase!")
        print("Please review the detailed report and take immediate action.")
        
        print("\n🔍 Sample Findings:")
        for i, finding in enumerate(report['findings'][:5]):
            print(f"  📄 {finding['file_path']}:{finding['line_number']} - {finding['secret_type']} (confidence: {finding['confidence_score']})")
        
        if len(report['findings']) > 5:
            print(f"  ... and {len(report['findings']) - 5} more findings. See full report for details.")
    else:
        print("\n✅ No secrets detected. Codebase appears secure!")
        
except Exception as e:
    print(f"Error reading report: {e}")
EOF
else
    print_color $RED "❌ Security report was not generated"
fi

# Check if redacted files were created
if [ -d "redacted" ]; then
    redacted_count=$(find redacted -type f | wc -l)
    if [ $redacted_count -gt 0 ]; then
        print_color $GREEN "✅ Redacted files created: $redacted_count files in redacted/"
    fi
fi

# Validation Tests
print_color $YELLOW "\n🔬 Running validation tests..."

validation_passed=true

# Test validation using Python
python3 << 'EOF'
import json
import os
import sys

validation_passed = True

try:
    with open("reports/security_report.json", 'r') as f:
        report = json.load(f)
    
    # Test 1: Verify app.py secrets are detected
    if os.path.exists("app.py"):
        app_findings = [f for f in report['findings'] if 'app.py' in f['file_path']]
        if app_findings:
            print("✅ Test 1: app.py secrets detected")
        else:
            print("❌ Test 1: app.py secrets NOT detected")
            validation_passed = False
    
    # Test 2: Verify config.yaml secrets are detected  
    if os.path.exists("config.yaml"):
        config_findings = [f for f in report['findings'] if 'config.yaml' in f['file_path']]
        if config_findings:
            print("✅ Test 2: config.yaml secrets detected")
        else:
            print("❌ Test 2: config.yaml secrets NOT detected")
            validation_passed = False
    
    # Test 3: Verify report contains required fields
    required_fields = ['scan_timestamp', 'summary', 'findings', 'recommendations', 'remediation_steps']
    missing_fields = [field for field in required_fields if field not in report]
    
    if not missing_fields:
        print("✅ Test 3: Security report structure validated")
    else:
        print(f"❌ Test 3: Security report missing fields: {', '.join(missing_fields)}")
        validation_passed = False
    
    # Test 4: Verify redacted files don't contain original secrets
    if os.path.exists("redacted"):
        secrets_in_redacted = False
        for root, dirs, files in os.walk("redacted"):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        # Check for common secret patterns
                        if any(secret in content for secret in [
                            'sk-12345abcde67890SECRET',
                            'supersecret123', 
                            'AKIAIOSFODNN7EXAMPLE',
                            'MyDBpass2025'
                        ]):
                            secrets_in_redacted = True
                            break
                except:
                    pass
            if secrets_in_redacted:
                break
        
        if not secrets_in_redacted:
            print("✅ Test 4: Redacted files validated (no secrets found)")
        else:
            print("❌ Test 4: Redacted files still contain secrets")
            validation_passed = False

except Exception as e:
    print(f"Error during validation: {e}")
    validation_passed = False

# Exit with appropriate code
sys.exit(0 if validation_passed else 1)
EOF

validation_exit_code=$?

# Final Results
print_color $CYAN "\n🏁 FINAL RESULTS"
print_color $CYAN "================="

if [ $test_exit_code -eq 0 ] && [ $validation_exit_code -eq 0 ]; then
    print_color $GREEN "🎉 SUCCESS: All tests passed and validation completed!"
    print_color $GREEN "\nThe secrets detection system is working correctly and ready for use."
    
    print_color $NC "\n📋 Generated Files:"
    print_color $NC "  - reports/security_report.json (detailed security report)"
    if [ -d "redacted" ]; then
        print_color $NC "  - redacted/ (sanitized versions of files with secrets)"
    fi
    
    print_color $NC "\n🔧 Usage Examples:"
    print_color $NC "  python3 secrets_detector.py --scan-path /path/to/project --redact --report my_report.json"
    print_color $NC "  python3 secrets_detector.py --help"
    
    exit 0
else
    print_color $RED "❌ FAILURE: Some tests failed or validation errors occurred."
    print_color $YELLOW "\nPlease review the output above and address any issues."
    
    if [ $test_exit_code -ne 0 ]; then
        print_color $RED "  - Unit tests failed"
    fi
    if [ $validation_exit_code -ne 0 ]; then
        print_color $RED "  - Validation tests failed"
    fi
    
    exit 1
fi