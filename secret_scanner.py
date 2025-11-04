#!/usr/bin/env python
"""Secret Scanner

Scans source files for potential plaintext secrets (API keys, passwords, tokens, private keys).
Generates a JSON report and (optionally) redacts secrets in-place.

Usage:
  python secret_scanner.py --scan . --report report.json --redact

Design:
  - Pattern based detection (regex)
  - Entropy heuristic for random-looking strings
  - Confidence scoring per finding
  - Optional redaction strategy (replace with env lookup or <REDACTED>)

Limitations:
  - Simple textual replacement may miss multi-line secrets
  - Entropy heuristic can produce false positives
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple, Dict


SECRET_FILE_EXTENSIONS = {'.py', '.env', '.txt', '.yaml', '.yml', '.json', '.cfg', '.ini'}


PATTERNS: List[Tuple[str, re.Pattern, float, str]] = [
    # (name, compiled_regex, base_confidence, remediation_hint)
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), 0.98, "Store in AWS credentials file or secret manager (e.g., AWS Secrets Manager)."),
    ("AWS Secret Access Key", re.compile(r"(?i)aws(.{0,20})?(secret|access).{0,5}['\"]([A-Za-z0-9/+=]{35,45})['\"]"), 0.98, "Remove from source; use IAM role or secret manager."),
    ("Generic API Key", re.compile(r"sk-[A-Za-z0-9]{10,}"), 0.95, "Use environment variable (e.g., os.getenv('API_KEY'))."),
    # Accept quoted OR unquoted password values until whitespace, comment, or line end
    ("Password Assignment", re.compile(r"(?i)password\s*[:=]\s*(?:['\"][^'\"\r\n]{4,}['\"]|[^#\s\r\n]{4,})"), 0.90, "Replace with environment variable (e.g., os.getenv('DB_PASSWORD'))."),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----"), 0.99, "Never commit private keys; use secure key management."),
]


QUOTED_STRING_REGEX = re.compile(r"['\"][A-Za-z0-9+/=:_-]{20,}['\"]")


@dataclass
class Finding:
    file: str
    line: int
    secret_type: str
    secret_snippet: str
    confidence: float
    remediation: str
    variable: Optional[str] = None


class SecretScanner:
    def __init__(self, root: Path, redact: bool = False, exclude_dirs: Optional[List[str]] = None):
        self.root = root
        self.redact = redact
        self.exclude_dirs = set(exclude_dirs or ['.git', '__pycache__', '.venv', 'venv'])
        self.findings: List[Finding] = []

    def scan(self):
        # Walk using rglob but prune by checking excluded directory names in path parts.
        for path in self.root.rglob('*'):
            # Skip anything under excluded directories
            if any(part in self.exclude_dirs for part in path.parts):
                continue
            if path.is_dir():
                continue
            if path.suffix.lower() not in SECRET_FILE_EXTENSIONS:
                continue
            try:
                text = path.read_text(encoding='utf-8', errors='ignore')
            except Exception:
                continue
            file_findings = self._scan_text(path, text)
            if self.redact and file_findings:
                new_text = self._apply_redactions(text, file_findings, path)
                if new_text != text:
                    path.write_text(new_text, encoding='utf-8')
            self.findings.extend(file_findings)

    def _scan_text(self, path: Path, text: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            for name, pattern, base_conf, remediation in PATTERNS:
                for m in pattern.finditer(line):
                    snippet = m.group(0)
                    var_name = self._extract_variable_name(line, snippet)
                    confidence = base_conf
                    findings.append(Finding(
                        file=str(path.relative_to(self.root)),
                        line=idx,
                        secret_type=name,
                        secret_snippet=self._shorten(snippet),
                        confidence=round(confidence, 3),
                        remediation=self._derive_remediation(remediation, var_name),
                        variable=var_name
                    ))
            # Entropy heuristic on quoted strings
            for q in QUOTED_STRING_REGEX.finditer(line):
                raw = q.group(0).strip('"\'')
                if any(k in line.lower() for k in ['password', 'key', 'secret', 'token']):
                    continue  # already caught by patterns
                if 'example' in raw.lower():
                    continue
                H = self._shannon_entropy(raw)
                if H >= 3.5 and len(raw) >= 20:
                    findings.append(Finding(
                        file=str(path.relative_to(self.root)),
                        line=idx,
                        secret_type='High-Entropy String',
                        secret_snippet=self._shorten(raw),
                        confidence=0.75,
                        remediation='Validate if this is a secret; if so move to environment variable or secret manager.'
                    ))
        return findings

    @staticmethod
    def _shannon_entropy(s: str) -> float:
        if not s:
            return 0.0
        freq = {c: s.count(c) for c in set(s)}
        length = len(s)
        return -sum((count/length) * math.log2(count/length) for count in freq.values())

    @staticmethod
    def _shorten(s: str, max_len: int = 60) -> str:
        return s if len(s) <= max_len else s[:max_len] + '...'

    @staticmethod
    def _extract_variable_name(line: str, snippet: str) -> Optional[str]:
        # Look for VAR_NAME = 'snippet'
        assign_regex = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]" + re.escape(snippet) + r"['\"]")
        m = assign_regex.search(line)
        if m:
            return m.group(1)
        # YAML style: key: snippet
        yaml_regex = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*['\"]?" + re.escape(snippet) + r"['\"]?")
        m2 = yaml_regex.search(line)
        if m2:
            return m2.group(1)
        return None

    @staticmethod
    def _derive_remediation(base: str, var_name: Optional[str]) -> str:
        if var_name:
            env = var_name.upper()
            return f"{base} Use environment variable {env}."
        return base

    def _apply_redactions(self, text: str, findings: List[Finding], path: Path) -> str:
        # Apply replacements cautiously; avoid overlapping by processing unique snippets
        lines = text.splitlines()
        # Sort findings to handle longer snippets first
        unique = []
        seen: set[Tuple[int,str]] = set()
        for f in findings:
            key = (f.line, f.secret_snippet)
            if key not in seen:
                unique.append(f)
                seen.add(key)
        unique.sort(key=lambda f: len(f.secret_snippet), reverse=True)
        for f in unique:
            idx = f.line - 1
            if 0 <= idx < len(lines):
                line = lines[idx]
                snippet = f.secret_snippet
                if f.variable and path.suffix == '.py':
                    env_var = f.variable.upper()
                    # Replace the assigned value only
                    assign_regex = re.compile(rf"({f.variable}\s*=\s*)['\"]{re.escape(snippet)}['\"]")
                    new_line, count = assign_regex.subn(rf"\1os.getenv('{env_var}', '<REDACTED>')", line)
                    if count:
                        if 'import os' not in text and 'os.getenv' in new_line:
                            # We'll add import at top later if needed
                            pass
                        line = new_line
                if snippet in line:
                    line = line.replace(snippet, '<REDACTED>', 1)
                lines[idx] = line
        new_text = '\n'.join(lines)
        if path.suffix == '.py' and 'os.getenv' in new_text and 'import os' not in new_text.split('\n', 3)[0:5]:
            new_text = 'import os\n' + new_text
        return new_text

    def to_report(self) -> Dict:
        return {
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'root': str(self.root),
            'summary': {
                'total_files_scanned': len({f.file for f in self.findings}),
                'total_findings': len(self.findings),
            },
            'findings': [asdict(f) for f in self.findings],
        }


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description='Scan for hard-coded secrets.')
    p.add_argument('--scan', type=str, default='.', help='Path to scan recursively.')
    p.add_argument('--report', type=str, default='output.json', help='Path to write JSON report (default: output.json).')
    p.add_argument('--redact', action='store_true', help='Redact detected secrets in-place.')
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None):
    args = parse_args(argv)
    root = Path(args.scan).resolve()
    scanner = SecretScanner(root=root, redact=args.redact)
    scanner.scan()
    report = scanner.to_report()
    with open(args.report, 'w', encoding='utf-8') as fh:
        json.dump(report, fh, indent=2)
    print(f"Report written to {args.report} with {report['summary']['total_findings']} findings.")
    if args.redact:
        print('Redaction applied where possible.')


if __name__ == '__main__':
    main()
