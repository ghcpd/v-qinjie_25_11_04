#!/usr/bin/env powershell

<#
.SYNOPSIS
    Cybersecurity Secrets Detection - One-Click Automated Validation Script
    
.DESCRIPTION
    This script runs the complete secrets detection workflow including:
    - Environment setup and dependency installation
    - Automated test suite execution
    - Secrets scanning on sample files
    - Report generation and validation
    - Results summary and recommendations
    
.EXAMPLE
    .\run_test.ps1
#>

param(
    [switch]$SkipSetup,
    [switch]$Verbose,
    [string]$ScanPath = "."
)

# Set error action preference
$ErrorActionPreference = "Stop"

# Function to write colored output
function Write-ColoredOutput {
    param(
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
}

# Function to check command availability
function Test-Command {
    param([string]$Command)
    try {
        Get-Command $Command -ErrorAction Stop | Out-Null
        return $true
    }
    catch {
        return $false
    }
}

Write-ColoredOutput "🚀 Cybersecurity Secrets Detection - Automated Validation" "Cyan"
Write-ColoredOutput "================================================================" "Cyan"

# Check if Python is available
if (-not (Test-Command "python")) {
    Write-ColoredOutput "❌ Python is not installed or not in PATH" "Red"
    Write-ColoredOutput "Please install Python 3.7+ and ensure it's in your PATH" "Yellow"
    exit 1
}

# Get Python version
$pythonVersion = python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-ColoredOutput "✅ Python $pythonVersion detected" "Green"

# Check if we're in the correct directory
if (-not (Test-Path "secrets_detector.py")) {
    Write-ColoredOutput "❌ secrets_detector.py not found. Please run this script from the project directory." "Red"
    exit 1
}

# Environment Setup
if (-not $SkipSetup) {
    Write-ColoredOutput "`n🔧 Setting up environment..." "Yellow"
    
    # Install dependencies
    Write-ColoredOutput "📥 Installing dependencies..." "White"
    try {
        python -m pip install --upgrade pip | Out-Null
        python -m pip install -r requirements.txt | Out-Null
        Write-ColoredOutput "✅ Dependencies installed successfully" "Green"
    }
    catch {
        Write-ColoredOutput "❌ Failed to install dependencies: $_" "Red"
        exit 1
    }
    
    # Create output directories
    Write-ColoredOutput "📁 Creating output directories..." "White"
    New-Item -ItemType Directory -Force -Path "redacted", "reports", "test_results" | Out-Null
    Write-ColoredOutput "✅ Output directories created" "Green"
}

# Run Test Suite
Write-ColoredOutput "`n🧪 Running automated test suite..." "Yellow"
try {
    $testResult = python test_secrets_detector.py
    $testExitCode = $LASTEXITCODE
    
    if ($Verbose) {
        Write-Output $testResult
    }
    
    if ($testExitCode -eq 0) {
        Write-ColoredOutput "✅ All tests passed!" "Green"
    } else {
        Write-ColoredOutput "❌ Some tests failed. Check output above for details." "Red"
        if (-not $Verbose) {
            Write-ColoredOutput "Run with -Verbose flag to see detailed test output." "Yellow"
        }
    }
} catch {
    Write-ColoredOutput "❌ Failed to run test suite: $_" "Red"
    exit 1
}

# Run Secrets Detection on Sample Files
Write-ColoredOutput "`n🔍 Running secrets detection on sample files..." "Yellow"

try {
    # Run the detector with redaction and report generation
    $scanOutput = python secrets_detector.py --scan-path $ScanPath --redact --output-dir "redacted" --report "reports/security_report.json" --min-confidence 0.5
    $scanExitCode = $LASTEXITCODE
    
    if ($Verbose) {
        Write-Output $scanOutput
    }
    
    Write-ColoredOutput "✅ Secrets detection completed" "Green"
    
    # Check if report was generated
    if (Test-Path "reports/security_report.json") {
        Write-ColoredOutput "✅ Security report generated: reports/security_report.json" "Green"
        
        # Read and display report summary
        $report = Get-Content "reports/security_report.json" | ConvertFrom-Json
        
        Write-ColoredOutput "`n📊 SCAN RESULTS SUMMARY" "Cyan"
        Write-ColoredOutput "========================" "Cyan"
        Write-ColoredOutput "Files scanned: $($report.summary.total_files_scanned)" "White"
        Write-ColoredOutput "Secrets found: $($report.summary.total_secrets_found)" "White"
        Write-ColoredOutput "High confidence: $($report.summary.high_confidence_secrets)" "White"
        Write-ColoredOutput "Secret types: $($report.summary.secret_types_found -join ', ')" "White"
        
        if ($report.summary.total_secrets_found -gt 0) {
            Write-ColoredOutput "`n⚠️  SECURITY ALERT: Secrets detected in codebase!" "Red"
            Write-ColoredOutput "Please review the detailed report and take immediate action." "Yellow"
            
            # Show first few findings
            Write-ColoredOutput "`n🔍 Sample Findings:" "Yellow"
            $firstFiveFindings = $report.findings | Select-Object -First 5
            foreach ($finding in $firstFiveFindings) {
                Write-ColoredOutput "  📄 $($finding.file_path):$($finding.line_number) - $($finding.secret_type) (confidence: $($finding.confidence_score))" "White"
            }
            
            if ($report.findings.Count -gt 5) {
                Write-ColoredOutput "  ... and $($report.findings.Count - 5) more findings. See full report for details." "Gray"
            }
        } else {
            Write-ColoredOutput "`n✅ No secrets detected. Codebase appears secure!" "Green"
        }
    } else {
        Write-ColoredOutput "❌ Security report was not generated" "Red"
    }
    
    # Check if redacted files were created
    if (Test-Path "redacted") {
        $redactedFiles = Get-ChildItem "redacted" -Recurse -File
        if ($redactedFiles.Count -gt 0) {
            Write-ColoredOutput "✅ Redacted files created: $($redactedFiles.Count) files in redacted/" "Green"
        }
    }
    
} catch {
    Write-ColoredOutput "❌ Failed to run secrets detection: $_" "Red"
    exit 1
}

# Validation Tests
Write-ColoredOutput "`n🔬 Running validation tests..." "Yellow"

$validationPassed = $true

# Test 1: Verify app.py secrets are detected
if (Test-Path "app.py") {
    $appFindings = $report.findings | Where-Object { $_.file_path -like "*app.py" }
    if ($appFindings.Count -gt 0) {
        Write-ColoredOutput "✅ Test 1: app.py secrets detected" "Green"
    } else {
        Write-ColoredOutput "❌ Test 1: app.py secrets NOT detected" "Red"
        $validationPassed = $false
    }
}

# Test 2: Verify config.yaml secrets are detected
if (Test-Path "config.yaml") {
    $configFindings = $report.findings | Where-Object { $_.file_path -like "*config.yaml" }
    if ($configFindings.Count -gt 0) {
        Write-ColoredOutput "✅ Test 2: config.yaml secrets detected" "Green"
    } else {
        Write-ColoredOutput "❌ Test 2: config.yaml secrets NOT detected" "Red"
        $validationPassed = $false
    }
}

# Test 3: Verify report contains required fields
$requiredFields = @('scan_timestamp', 'summary', 'findings', 'recommendations', 'remediation_steps')
$missingFields = @()
foreach ($field in $requiredFields) {
    if (-not ($report.PSObject.Properties.Name -contains $field)) {
        $missingFields += $field
    }
}

if ($missingFields.Count -eq 0) {
    Write-ColoredOutput "✅ Test 3: Security report structure validated" "Green"
} else {
    Write-ColoredOutput "❌ Test 3: Security report missing fields: $($missingFields -join ', ')" "Red"
    $validationPassed = $false
}

# Test 4: Verify redacted files don't contain original secrets
if (Test-Path "redacted") {
    $secretsInRedacted = $false
    $redactedFiles = Get-ChildItem "redacted" -Recurse -File
    
    foreach ($file in $redactedFiles) {
        $content = Get-Content $file.FullName -Raw -ErrorAction SilentlyContinue
        if ($content) {
            # Check for common secret patterns
            if ($content -match "sk-[a-zA-Z0-9]{20,}" -or 
                $content -match "supersecret123" -or 
                $content -match "AKIAIOSFODNN7EXAMPLE" -or
                $content -match "MyDBpass2025") {
                $secretsInRedacted = $true
                break
            }
        }
    }
    
    if (-not $secretsInRedacted) {
        Write-ColoredOutput "✅ Test 4: Redacted files validated (no secrets found)" "Green"
    } else {
        Write-ColoredOutput "❌ Test 4: Redacted files still contain secrets" "Red"
        $validationPassed = $false
    }
}

# Final Results
Write-ColoredOutput "`n🏁 FINAL RESULTS" "Cyan"
Write-ColoredOutput "=================" "Cyan"

if ($testExitCode -eq 0 -and $validationPassed) {
    Write-ColoredOutput "🎉 SUCCESS: All tests passed and validation completed!" "Green"
    Write-ColoredOutput "`nThe secrets detection system is working correctly and ready for use." "Green"
    
    Write-ColoredOutput "`n📋 Generated Files:" "White"
    Write-ColoredOutput "  - reports/security_report.json (detailed security report)" "Gray"
    if (Test-Path "redacted") {
        Write-ColoredOutput "  - redacted/ (sanitized versions of files with secrets)" "Gray"
    }
    
    Write-ColoredOutput "`n🔧 Usage Examples:" "White"
    Write-ColoredOutput "  python secrets_detector.py --scan-path /path/to/project --redact --report my_report.json" "Gray"
    Write-ColoredOutput "  python secrets_detector.py --help" "Gray"
    
    exit 0
} else {
    Write-ColoredOutput "❌ FAILURE: Some tests failed or validation errors occurred." "Red"
    Write-ColoredOutput "`nPlease review the output above and address any issues." "Yellow"
    
    if ($testExitCode -ne 0) {
        Write-ColoredOutput "  - Unit tests failed" "Red"
    }
    if (-not $validationPassed) {
        Write-ColoredOutput "  - Validation tests failed" "Red"
    }
    
    exit 1
}