# Secret Scanning Toolkit

This repository contains an automated secret scanner capable of detecting hard-coded credentials across common text-based configuration and source files.

## Features

- Regex pattern detection (API keys, AWS keys, passwords, private key headers)
- High-entropy heuristic for random-looking strings
- In-place optional redaction (`--redact`)
- JSON report with file, line, type, remediation, confidence
- Pytest-based validation suite
- One-click scripts: `run_test.sh` (Unix) / `run_test.ps1` (Windows)

## Usage

```bash
python secret_scanner.py --scan . --report output.json
python secret_scanner.py --scan . --report output.json --redact
```

## Report Structure

```json
{
  "generated_at": "2025-11-04T00:00:00Z",
  "root": "/path/to/root",
  "summary": {"total_files_scanned": 3, "total_findings": 5},
  "findings": [
    {
      "file": "app.py",
      "line": 3,
      "secret_type": "Generic API Key",
      "secret_snippet": "sk-12345abcde...",
      "confidence": 0.95,
      "remediation": "Use environment variable API_KEY.",
      "variable": "API_KEY"
    }
  ]
}
```

## Security Notes

- Always validate suspected secrets before redaction
- Rotate any leaked credentials immediately
- Prefer cloud-native secret managers (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault)

## Testing

```bash
./run_test.sh
```

Or on Windows PowerShell:

```powershell
./run_test.ps1
```

## Next Improvements

- Add SARIF output
- Add Git pre-commit hook integration
- Support ignore rules (.secretsignore)
