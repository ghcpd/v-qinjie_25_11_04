#!/bin/bash
# One-Click Secrets Assessment and Validation Script
# Automated cybersecurity assessment for secrets exposure

set -e  # Exit on any error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Function to print colored output
print_header() {
    echo -e "${PURPLE}$1${NC}"
}

print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_step() {
    echo -e "${BLUE}[STEP]${NC} $1"
}

print_result() {
    echo -e "${CYAN}[RESULT]${NC} $1"
}

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORTS_DIR="$SCRIPT_DIR/reports"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="$REPORTS_DIR/security_assessment_$TIMESTAMP.json"
TEST_RESULTS_FILE="$REPORTS_DIR/test_results_$TIMESTAMP.json"
SUMMARY_FILE="$REPORTS_DIR/assessment_summary_$TIMESTAMP.txt"

# Create reports directory
mkdir -p "$REPORTS_DIR"

echo
print_header "=============================================================="
print_header "    SECRETS DETECTION AND ASSESSMENT TOOL - VALIDATION"
print_header "=============================================================="
echo
print_status "Starting comprehensive cybersecurity assessment..."
print_status "Timestamp: $(date)"
print_status "Working directory: $SCRIPT_DIR"
print_status "Reports directory: $REPORTS_DIR"
echo

# Step 1: Environment Verification
print_step "1. Verifying Environment Setup"
echo "   Checking Python installation..."

if ! command -v python3 &> /dev/null; then
    print_error "Python 3 is not installed"
    exit 1
fi

PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
print_status "Python version: $PYTHON_VERSION"

echo "   Checking required modules..."
python3 -c "
import sys
required_modules = ['yaml', 're', 'json', 'pathlib', 'datetime']
missing_modules = []

for module in required_modules:
    try:
        __import__(module)
    except ImportError:
        missing_modules.append(module)

if missing_modules:
    print(f'Missing modules: {missing_modules}')
    sys.exit(1)
else:
    print('All required modules available')
" || {
    print_error "Missing required Python modules"
    print_status "Installing requirements..."
    pip3 install -r requirements.txt
}

print_result "✓ Environment verification complete"
echo

# Step 2: Run Test Suite
print_step "2. Running Automated Test Suite"
echo "   Executing comprehensive test cases..."

TEST_OUTPUT=$(python3 test_secrets.py 2>&1)
TEST_EXIT_CODE=$?

echo "$TEST_OUTPUT" > "$REPORTS_DIR/test_output_$TIMESTAMP.log"

if [ $TEST_EXIT_CODE -eq 0 ]; then
    print_result "✓ All tests passed successfully"
else
    print_warning "⚠ Some tests failed (exit code: $TEST_EXIT_CODE)"
    print_status "Test output saved to: $REPORTS_DIR/test_output_$TIMESTAMP.log"
fi
echo

# Step 3: Secrets Detection
print_step "3. Running Secrets Detection Scan"
echo "   Scanning for hard-coded credentials and sensitive information..."

DETECTION_OUTPUT=$(python3 secrets_detector.py 2>&1)
DETECTION_EXIT_CODE=$?

if [ $DETECTION_EXIT_CODE -eq 0 ]; then
    print_result "✓ Secrets detection scan completed"
    
    # Check if security report was generated
    if [ -f "security_assessment_report.json" ]; then
        mv "security_assessment_report.json" "$REPORT_FILE"
        print_status "Security report saved to: $REPORT_FILE"
        
        # Extract key metrics from report
        TOTAL_SECRETS=$(python3 -c "
import json
try:
    with open('$REPORT_FILE', 'r') as f:
        report = json.load(f)
    print(report.get('total_secrets_found', 0))
except:
    print('0')
")
        
        FILES_AFFECTED=$(python3 -c "
import json
try:
    with open('$REPORT_FILE', 'r') as f:
        report = json.load(f)
    print(report.get('files_affected', 0))
except:
    print('0')
")
        
        RISK_SCORE=$(python3 -c "
import json
try:
    with open('$REPORT_FILE', 'r') as f:
        report = json.load(f)
    print(f\"{report.get('overall_risk_score', 0):.1f}\")
except:
    print('0.0')
")
        
        print_result "Found $TOTAL_SECRETS secrets in $FILES_AFFECTED files (Risk Score: $RISK_SCORE/10)"
    else
        print_warning "Security report not generated"
    fi
else
    print_error "Secrets detection failed (exit code: $DETECTION_EXIT_CODE)"
fi
echo

# Step 4: Remediation
print_step "4. Running Remediation Process"
echo "   Creating redacted files and secure configuration templates..."

REMEDIATION_OUTPUT=$(python3 remediation.py 2>&1)
REMEDIATION_EXIT_CODE=$?

if [ $REMEDIATION_EXIT_CODE -eq 0 ]; then
    print_result "✓ Remediation process completed"
    
    # Check for generated files
    if [ -d "redacted_files" ]; then
        REDACTED_COUNT=$(find redacted_files -type f | wc -l)
        print_status "Generated $REDACTED_COUNT redacted files"
    fi
    
    if [ -f ".env.template" ]; then
        print_status "Environment template created: .env.template"
    fi
    
    if [ -d "secure_examples" ]; then
        EXAMPLES_COUNT=$(find secure_examples -type f | wc -l)
        print_status "Generated $EXAMPLES_COUNT secure code examples"
    fi
else
    print_error "Remediation process failed (exit code: $REMEDIATION_EXIT_CODE)"
fi
echo

# Step 5: Generate Summary Report
print_step "5. Generating Assessment Summary"

cat > "$SUMMARY_FILE" << EOF
SECRETS DETECTION AND ASSESSMENT SUMMARY
========================================

Assessment Date: $(date)
Assessment Duration: $(date +%s) seconds
Report Generated: $TIMESTAMP

SCAN RESULTS:
- Total secrets found: $TOTAL_SECRETS
- Files affected: $FILES_AFFECTED
- Overall risk score: $RISK_SCORE/10

TEST RESULTS:
- Test suite exit code: $TEST_EXIT_CODE
- Detection exit code: $DETECTION_EXIT_CODE
- Remediation exit code: $REMEDIATION_EXIT_CODE

GENERATED ARTIFACTS:
EOF

# List all generated files
echo "- Security report: $(basename "$REPORT_FILE")" >> "$SUMMARY_FILE"
echo "- Test output: test_output_$TIMESTAMP.log" >> "$SUMMARY_FILE"

if [ -d "redacted_files" ]; then
    echo "- Redacted files directory: redacted_files/" >> "$SUMMARY_FILE"
fi

if [ -f ".env.template" ]; then
    echo "- Environment template: .env.template" >> "$SUMMARY_FILE"
fi

if [ -d "secure_examples" ]; then
    echo "- Secure code examples: secure_examples/" >> "$SUMMARY_FILE"
fi

cat >> "$SUMMARY_FILE" << EOF

NEXT STEPS:
1. Review the detailed security report: $(basename "$REPORT_FILE")
2. Examine redacted files to understand secret locations
3. Implement environment variables using .env.template
4. Replace insecure code with patterns from secure_examples/
5. Rotate all exposed credentials immediately
6. Add secrets scanning to CI/CD pipeline
7. Regular security assessments (recommended: weekly)

RISK ASSESSMENT:
EOF

if (( $(echo "$RISK_SCORE >= 8.0" | bc -l) )); then
    echo "CRITICAL: Immediate action required - Multiple high-confidence secrets detected" >> "$SUMMARY_FILE"
elif (( $(echo "$RISK_SCORE >= 6.0" | bc -l) )); then
    echo "HIGH: Urgent remediation needed - Significant security exposure" >> "$SUMMARY_FILE"
elif (( $(echo "$RISK_SCORE >= 3.0" | bc -l) )); then
    echo "MEDIUM: Remediation recommended - Some security concerns identified" >> "$SUMMARY_FILE"
else
    echo "LOW: Good security posture - Minor or no issues detected" >> "$SUMMARY_FILE"
fi

print_result "✓ Assessment summary saved to: $SUMMARY_FILE"
echo

# Step 6: Display Results
print_step "6. Assessment Results"
echo

# Show summary
cat "$SUMMARY_FILE"
echo

# Step 7: Validation Report
print_step "7. Validation Status"

OVERALL_STATUS="PASS"

if [ $TEST_EXIT_CODE -ne 0 ]; then
    print_warning "Test suite validation: FAILED"
    OVERALL_STATUS="FAIL"
else
    print_result "Test suite validation: PASSED"
fi

if [ $DETECTION_EXIT_CODE -ne 0 ]; then
    print_warning "Secrets detection: FAILED"
    OVERALL_STATUS="FAIL"
else
    print_result "Secrets detection: PASSED"
fi

if [ $REMEDIATION_EXIT_CODE -ne 0 ]; then
    print_warning "Remediation process: FAILED"
    OVERALL_STATUS="FAIL"
else
    print_result "Remediation process: PASSED"
fi

echo

# Final status
if [ "$OVERALL_STATUS" = "PASS" ]; then
    print_header "=============================================================="
    print_header "                     VALIDATION PASSED"
    print_header "=============================================================="
    print_result "✓ All components validated successfully"
    print_status "Secrets assessment tool is functioning correctly"
    
    if [ "$TOTAL_SECRETS" -gt 0 ]; then
        print_warning "⚠ WARNING: $TOTAL_SECRETS secrets detected in your code"
        print_warning "Please review the security report and implement remediation"
    fi
    
    EXIT_CODE=0
else
    print_header "=============================================================="
    print_header "                     VALIDATION FAILED"
    print_header "=============================================================="
    print_error "✗ Some components failed validation"
    print_error "Please check the logs and fix the issues"
    EXIT_CODE=1
fi

echo
print_status "Detailed reports available in: $REPORTS_DIR"
print_status "For support, check the README.md or contact the security team"
echo

# Cleanup temporary files (optional)
# Uncomment the following lines if you want to clean up test artifacts
# rm -rf __pycache__ 2>/dev/null || true
# rm -rf .pytest_cache 2>/dev/null || true

exit $EXIT_CODE