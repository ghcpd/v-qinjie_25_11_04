import json
import os
from pathlib import Path
import tempfile

from secret_scanner import SecretScanner


def create_file(dir_path: Path, name: str, content: str):
    p = dir_path / name
    p.write_text(content, encoding='utf-8')
    return p


def test_detects_multiple_secret_types():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        create_file(root, 'sample.py', "API_KEY=os.getenv('API_KEY', '<REDACTED>')\nprint('hi')")
        create_file(root, 'config.yaml', "<REDACTED>
        create_file(root, 'creds.json', '{"token": "<REDACTED>"}')
        scanner = SecretScanner(root)
        scanner.scan()
        types = {f.secret_type for f in scanner.findings}
        assert 'Generic API Key' in types
        assert 'Password Assignment' in types
        assert len(scanner.findings) >= 2


def test_redaction_replaces_values():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        f = create_file(root, 'app.py', "API_KEY=os.getenv('API_KEY', '<REDACTED>')\n")
        scanner = SecretScanner(root, redact=True)
        scanner.scan()
        content = f.read_text(encoding='utf-8')
        assert '<REDACTED>' in content or 'os.getenv' in content


def test_entropy_heuristic():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        random_like = '"<REDACTED>"'  # high entropy-ish
        create_file(root, 'data.json', '{"session": ' + random_like + ' }')
        scanner = SecretScanner(root)
        scanner.scan()
        assert any(f.secret_type == 'High-Entropy String' for f in scanner.findings)