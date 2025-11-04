# One-Click Secrets Assessment and Validation Script (PowerShell)
# Automated cybersecurity assessment for secrets exposure

param(
    [string]$OutputDir = "reports",
    [switch]$SkipTests = $false,
    [switch]$Verbose = $false
)

# Enable error handling
$ErrorActionPreference = "Stop"

# Colors for output
function Write-Header { param($Message) Write-Host $Message -ForegroundColor Magenta }
function Write-Status { param($Message) Write-Host "[INFO] $Message" -ForegroundColor Green }
function Write-Warning { param($Message) Write-Host "[WARN] $Message" -ForegroundColor Yellow }
function Write-Error { param($Message) Write-Host "[ERROR] $Message" -ForegroundColor Red }
function Write-Step { param($Message) Write-Host "[STEP] $Message" -ForegroundColor Blue }
function Write-Result { param($Message) Write-Host "[RESULT] $Message" -ForegroundColor Cyan }

# Configuration
$ScriptDir = $PSScriptRoot
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportsDir = Join-Path $ScriptDir $OutputDir
$ReportFile = Join-Path $ReportsDir "security_assessment_$Timestamp.json"
$SummaryFile = Join-Path $ReportsDir "assessment_summary_$Timestamp.txt"

# Create reports directory
if (!(Test-Path $ReportsDir)) {
    New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null
}

Write-Host ""
Write-Header "=============================================================="
Write-Header "    SECRETS DETECTION AND ASSESSMENT TOOL - VALIDATION"
Write-Header "=============================================================="
Write-Host ""
Write-Status "Starting comprehensive cybersecurity assessment..."
Write-Status "Timestamp: $(Get-Date)"
Write-Status "Working directory: $ScriptDir"
Write-Status "Reports directory: $ReportsDir"
Write-Host ""

# Step 1: Environment Verification
Write-Step "1. Verifying Environment Setup"
Write-Host "   Checking Python installation..."

try {
    $PythonVersion = & python --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Python not found"
    }
    Write-Status "Python version: $PythonVersion"
}
catch {
    Write-Error "Python 3 is not installed or not in PATH"
    exit 1
}

Write-Host "   Checking required modules..."
try {
    $TestModules = @"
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
"@
    
    $ModuleCheck = & python -c $TestModules 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Missing required Python modules"
        Write-Status "Installing requirements..."
        & pip install -r requirements.txt
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install requirements"
        }
    }
    else {
        Write-Status $ModuleCheck
    }
}
catch {
    Write-Error "Failed to verify Python environment: $_"
    exit 1
}

Write-Result "✓ Environment verification complete"
Write-Host ""

# Step 2: Run Test Suite (optional)
$TestExitCode = 0
if (!$SkipTests) {
    Write-Step "2. Running Automated Test Suite"
    Write-Host "   Executing comprehensive test cases..."
    
    try {
        $TestOutput = & python test_secrets.py 2>&1
        $TestExitCode = $LASTEXITCODE
        
        $TestLogFile = Join-Path $ReportsDir "test_output_$Timestamp.log"
        $TestOutput | Out-File -FilePath $TestLogFile -Encoding UTF8
        
        if ($TestExitCode -eq 0) {
            Write-Result "✓ All tests passed successfully"
        }
        else {
            Write-Warning "⚠ Some tests failed (exit code: $TestExitCode)"
            Write-Status "Test output saved to: $TestLogFile"
        }
    }
    catch {
        Write-Error "Test execution failed: $_"
        $TestExitCode = 1
    }
}
else {
    Write-Status "Skipping test suite (--SkipTests specified)"
}
Write-Host ""

# Step 3: Secrets Detection
Write-Step "3. Running Secrets Detection Scan"
Write-Host "   Scanning for hard-coded credentials and sensitive information..."

$DetectionExitCode = 0
try {
    $DetectionOutput = & python secrets_detector.py 2>&1
    $DetectionExitCode = $LASTEXITCODE
    
    if ($DetectionExitCode -eq 0) {
        Write-Result "✓ Secrets detection scan completed"
        
        # Check if security report was generated
        $TempReportFile = Join-Path $ScriptDir "security_assessment_report.json"
        if (Test-Path $TempReportFile) {
            Move-Item $TempReportFile $ReportFile -Force
            Write-Status "Security report saved to: $ReportFile"
            
            # Extract key metrics from report
            try {
                $Report = Get-Content $ReportFile | ConvertFrom-Json
                $TotalSecrets = $Report.total_secrets_found
                $FilesAffected = $Report.files_affected
                $RiskScore = [math]::Round($Report.overall_risk_score, 1)
                
                Write-Result "Found $TotalSecrets secrets in $FilesAffected files (Risk Score: $RiskScore/10)"
            }
            catch {
                Write-Warning "Could not parse security report metrics"
                $TotalSecrets = "Unknown"
                $FilesAffected = "Unknown" 
                $RiskScore = "Unknown"
            }
        }
        else {
            Write-Warning "Security report not generated"
            $TotalSecrets = 0
            $FilesAffected = 0
            $RiskScore = 0
        }
    }
    else {
        Write-Error "Secrets detection failed (exit code: $DetectionExitCode)"
        $TotalSecrets = 0
        $FilesAffected = 0
        $RiskScore = 0
    }
}
catch {
    Write-Error "Secrets detection execution failed: $_"
    $DetectionExitCode = 1
    $TotalSecrets = 0
    $FilesAffected = 0
    $RiskScore = 0
}
Write-Host ""

# Step 4: Remediation
Write-Step "4. Running Remediation Process"
Write-Host "   Creating redacted files and secure configuration templates..."

$RemediationExitCode = 0
try {
    $RemediationOutput = & python remediation.py 2>&1
    $RemediationExitCode = $LASTEXITCODE
    
    if ($RemediationExitCode -eq 0) {
        Write-Result "✓ Remediation process completed"
        
        # Check for generated files
        if (Test-Path "redacted_files") {
            $RedactedCount = (Get-ChildItem -Path "redacted_files" -File -Recurse).Count
            Write-Status "Generated $RedactedCount redacted files"
        }
        
        if (Test-Path ".env.template") {
            Write-Status "Environment template created: .env.template"
        }
        
        if (Test-Path "secure_examples") {
            $ExamplesCount = (Get-ChildItem -Path "secure_examples" -File -Recurse).Count
            Write-Status "Generated $ExamplesCount secure code examples"
        }
    }
    else {
        Write-Error "Remediation process failed (exit code: $RemediationExitCode)"
    }
}
catch {
    Write-Error "Remediation execution failed: $_"
    $RemediationExitCode = 1
}
Write-Host ""

# Step 5: Generate Summary Report
Write-Step "5. Generating Assessment Summary"

$AssessmentDuration = (Get-Date).Subtract($StartTime).TotalSeconds
$StartTime = Get-Date

$SummaryContent = @"
SECRETS DETECTION AND ASSESSMENT SUMMARY
========================================

Assessment Date: $(Get-Date)
Assessment Duration: $([math]::Round($AssessmentDuration, 2)) seconds
Report Generated: $Timestamp

SCAN RESULTS:
- Total secrets found: $TotalSecrets
- Files affected: $FilesAffected
- Overall risk score: $RiskScore/10

TEST RESULTS:
- Test suite exit code: $TestExitCode
- Detection exit code: $DetectionExitCode
- Remediation exit code: $RemediationExitCode

GENERATED ARTIFACTS:
- Security report: $(Split-Path $ReportFile -Leaf)
"@

if (!$SkipTests) {
    $SummaryContent += "- Test output: test_output_$Timestamp.log`n"
}

if (Test-Path "redacted_files") {
    $SummaryContent += "- Redacted files directory: redacted_files/`n"
}

if (Test-Path ".env.template") {
    $SummaryContent += "- Environment template: .env.template`n"
}

if (Test-Path "secure_examples") {
    $SummaryContent += "- Secure code examples: secure_examples/`n"
}

$SummaryContent += @"

NEXT STEPS:
1. Review the detailed security report: $(Split-Path $ReportFile -Leaf)
2. Examine redacted files to understand secret locations
3. Implement environment variables using .env.template
4. Replace insecure code with patterns from secure_examples/
5. Rotate all exposed credentials immediately
6. Add secrets scanning to CI/CD pipeline
7. Regular security assessments (recommended: weekly)

RISK ASSESSMENT:
"@

# Risk assessment logic
try {
    $RiskScoreNum = [double]$RiskScore
    if ($RiskScoreNum -ge 8.0) {
        $SummaryContent += "CRITICAL: Immediate action required - Multiple high-confidence secrets detected"
    }
    elseif ($RiskScoreNum -ge 6.0) {
        $SummaryContent += "HIGH: Urgent remediation needed - Significant security exposure"
    }
    elseif ($RiskScoreNum -ge 3.0) {
        $SummaryContent += "MEDIUM: Remediation recommended - Some security concerns identified"
    }
    else {
        $SummaryContent += "LOW: Good security posture - Minor or no issues detected"
    }
}
catch {
    $SummaryContent += "UNKNOWN: Could not determine risk level - Review detailed report"
}

$SummaryContent | Out-File -FilePath $SummaryFile -Encoding UTF8
Write-Result "✓ Assessment summary saved to: $SummaryFile"
Write-Host ""

# Step 6: Display Results
Write-Step "6. Assessment Results"
Write-Host ""
Write-Host $SummaryContent
Write-Host ""

# Step 7: Validation Status
Write-Step "7. Validation Status"

$OverallStatus = "PASS"

if (!$SkipTests) {
    if ($TestExitCode -ne 0) {
        Write-Warning "Test suite validation: FAILED"
        $OverallStatus = "FAIL"
    }
    else {
        Write-Result "Test suite validation: PASSED"
    }
}

if ($DetectionExitCode -ne 0) {
    Write-Warning "Secrets detection: FAILED"
    $OverallStatus = "FAIL"
}
else {
    Write-Result "Secrets detection: PASSED"
}

if ($RemediationExitCode -ne 0) {
    Write-Warning "Remediation process: FAILED"
    $OverallStatus = "FAIL"
}
else {
    Write-Result "Remediation process: PASSED"
}

Write-Host ""

# Final status
if ($OverallStatus -eq "PASS") {
    Write-Header "=============================================================="
    Write-Header "                     VALIDATION PASSED"
    Write-Header "=============================================================="
    Write-Result "✓ All components validated successfully"
    Write-Status "Secrets assessment tool is functioning correctly"
    
    if ($TotalSecrets -gt 0) {
        Write-Warning "⚠ WARNING: $TotalSecrets secrets detected in your code"
        Write-Warning "Please review the security report and implement remediation"
    }
    
    $ExitCode = 0
}
else {
    Write-Header "=============================================================="
    Write-Header "                     VALIDATION FAILED"
    Write-Header "=============================================================="
    Write-Error "✗ Some components failed validation"
    Write-Error "Please check the logs and fix the issues"
    $ExitCode = 1
}

Write-Host ""
Write-Status "Detailed reports available in: $ReportsDir"
Write-Status "For support, check the README.md or contact the security team"
Write-Host ""

# Cleanup temporary files (optional)
# Remove-Item "__pycache__" -Recurse -Force -ErrorAction SilentlyContinue
# Remove-Item ".pytest_cache" -Recurse -Force -ErrorAction SilentlyContinue

exit $ExitCode