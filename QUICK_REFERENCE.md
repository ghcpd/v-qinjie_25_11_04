# Quick Reference Guide - Cybersecurity Secrets Detection Tool

## Quick Start

### One-Click Execution
```powershell
# Windows
.\run_test.ps1

# Linux/macOS  
chmod +x run_test.sh
./run_test.sh
```

This will:
1. Install dependencies
2. Run all automated tests
3. Scan sample files for secrets
4. Generate security report
5. Create redacted versions
6. Validate all functionality

## Command Reference

### Basic Scan
```bash
python secrets_detector.py --scan-path /path/to/project
```

### Full Scan with All Features
```bash
python secrets_detector.py \
  --scan-path . \
  --redact \
  --output-dir redacted \
  --report security_report.json \
  --min-confidence 0.5
```

### Run Tests Only
```bash
python test_secrets_detector.py
```

## File Locations

| File | Purpose |
|------|---------|
| `secrets_detector.py` | Main detection engine |
| `test_secrets_detector.py` | Automated test suite |
| `run_test.ps1` / `run_test.sh` | One-click automation |
| `reports/security_report.json` | Generated security report |
| `redacted/` | Sanitized files directory |
| `app.py` | Sample file with secrets (for testing) |
| `config.yaml` | Sample config with secrets (for testing) |

## Detected Secret Types

1. **API Keys** - OpenAI, Google API, generic keys
2. **AWS Credentials** - Access keys, secret keys
3. **Passwords** - Database, application passwords
4. **Private Keys** - RSA, OpenSSH keys
5. **JWT Tokens** - JSON Web Tokens
6. **GitHub Tokens** - Personal access tokens
7. **Database URLs** - Connection strings
8. **Slack Tokens** - Slack API tokens
9. **High Entropy Strings** - Potential secrets
10. **Custom Patterns** - Extensible pattern library

## Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--scan-path PATH` | Directory or file to scan | `.` (current) |
| `--redact` | Create redacted versions | `False` |
| `--output-dir DIR` | Redacted files output | `redacted` |
| `--report FILE` | Security report output | `security_report.json` |
| `--min-confidence N` | Minimum confidence (0.0-1.0) | `0.5` |

## Understanding Confidence Scores

- **0.9-1.0**: Very High - Almost certainly a real secret
- **0.7-0.9**: High - Likely a real secret
- **0.5-0.7**: Medium - Probably a secret, review recommended
- **0.3-0.5**: Low - Possible secret, may be example/test
- **0.0-0.3**: Very Low - Likely false positive

## Report Structure

```json
{
  "scan_timestamp": "when scan was run",
  "summary": {
    "total_files_scanned": "number of files",
    "total_secrets_found": "total findings",
    "high_confidence_secrets": "count with confidence >= 0.8",
    "secret_types_found": ["list", "of", "types"]
  },
  "findings": [
    {
      "file_path": "path/to/file",
      "line_number": 42,
      "line_content": "the actual line",
      "secret_type": "api_key",
      "confidence_score": 0.95,
      "start_pos": 10,
      "end_pos": 35
    }
  ],
  "recommendations": ["actionable", "advice"],
  "remediation_steps": ["step-by-step", "guidance"]
}
```

## Common Use Cases

### Pre-Commit Validation
```bash
# Add to your .git/hooks/pre-commit
python secrets_detector.py --scan-path . --min-confidence 0.8
```

### CI/CD Integration
```yaml
# Example GitHub Actions workflow
- name: Scan for secrets
  run: |
    pip install -r requirements.txt
    python secrets_detector.py --scan-path . --report secrets.json
    if [ $? -ne 0 ]; then exit 1; fi
```

### Security Audit
```bash
# Comprehensive scan with low threshold
python secrets_detector.py \
  --scan-path /path/to/entire/project \
  --redact \
  --report audit_report.json \
  --min-confidence 0.3
```

### Quick Check
```bash
# Scan single file
python secrets_detector.py --scan-path app.py
```

## Troubleshooting

### "Python not found"
- Install Python 3.7+ from python.org
- Ensure Python is in your PATH

### "Module not found"
```bash
pip install -r requirements.txt
```

### "Permission denied" (Linux/macOS)
```bash
chmod +x run_test.sh setup.sh
```

### Unicode encoding errors
- The fixed version removes emoji characters
- Should work on all Windows console encodings

### No secrets detected (when you expect some)
- Lower confidence threshold: `--min-confidence 0.3`
- Check file extensions are supported
- Verify file paths are correct

## Best Practices

### DO:
✅ Run regular security scans on all repositories
✅ Use in CI/CD pipelines for automated checking
✅ Review ALL findings, even low confidence ones
✅ Immediately revoke any exposed credentials
✅ Keep the tool updated with new patterns

### DON'T:
❌ Ignore low confidence findings without review
❌ Commit secrets even temporarily
❌ Rely solely on automated tools
❌ Skip manual security audits
❌ Share redacted files publicly (verify first)

## Next Steps After Finding Secrets

1. **Immediate**: Revoke/rotate exposed credentials
2. **Short-term**: Remove from version control history
3. **Long-term**: Implement secret management system
4. **Ongoing**: Add pre-commit hooks and CI/CD checks

## Support & Documentation

- **Full Documentation**: See `README.md`
- **Test Examples**: See `test_secrets_detector.py`
- **Deliverables Summary**: See `DELIVERABLES_SUMMARY.md`
- **Sample Reports**: Check `reports/` directory

## Performance Tips

- Use `--min-confidence 0.7` for faster scans (fewer false positives)
- Exclude large directories not containing code
- Run in Docker for consistent performance
- Scan incrementally during development

## Integration Examples

### Docker
```bash
docker build -t secrets-detector .
docker run -v $(pwd):/app secrets-detector
```

### Pre-commit Hook
```bash
#!/bin/sh
python secrets_detector.py --scan-path . --min-confidence 0.8
```

### Jenkins Pipeline
```groovy
stage('Security Scan') {
    steps {
        sh 'pip install -r requirements.txt'
        sh 'python secrets_detector.py --scan-path . --report secrets.json'
    }
}
```

---

**Quick Tip**: Start with `.\run_test.ps1` to see the tool in action with all features enabled!