from pathlib import Path

from scripts.secret_scanner import scan_file, scan_text


def test_detects_openai_api_key():
    findings = scan_text("API_KEY = 'sk-1234567890abcdef1234567890abcdef'")
    assert any(f["secret_type"] == "API key" for f in findings)


def test_detects_aws_credentials():
    sample = """aws_access_key_id = 'AKIAIOSFODNN7EXAMPLE'
aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"""
    findings = scan_text(sample)
    types = {f["secret_type"] for f in findings}
    assert "AWS access key" in types
    assert "AWS secret key" in types


def test_sanitized_repository_has_no_findings():
    repo_root = Path(__file__).resolve().parent.parent
    files_to_check = [repo_root / "app.py", repo_root / "config.yaml"]
    findings = []
    for file_path in files_to_check:
        findings.extend(scan_file(file_path))
    assert findings == []
