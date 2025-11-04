"""Utility helpers for scanning the repository for exposed secrets.

The scanner is intentionally lightweight so it can run during CI as well as in
ad-hoc environments.  It looks for common credential patterns and returns
structured metadata that downstream tooling (reports, tests) can consume.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Sequence

# Extensible registry of patterns.  Order matters for reporting when multiple
# patterns match the same line.
PATTERNS: Sequence[tuple[str, re.Pattern[str]]] = (
    ("openai_api_key", re.compile(r"sk-[A-Za-z0-9-]{16,}")),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "aws_secret_access_key",
        re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{32,64}(?![A-Za-z0-9/+=])"),
    ),
    (
        "password_assignment",
        re.compile(r"(?<![A-Za-z0-9_])password\s*[:=]\s*['\"]?([^'\"\n]+)['\"]?", re.IGNORECASE),
    ),
    (
        "token_assignment",
        re.compile(r"(?<![A-Za-z0-9_])token\s*[:=]\s*['\"]?([^'\"\n]+)['\"]?", re.IGNORECASE),
    ),
)

SENSITIVE_EXTENSIONS = {".py", ".yaml", ".yml", ".json", ".env"}

SAFE_SENTINELS = {
    "<REDACTED>",
    "${DB_PASSWORD",
    "${AWS_SECRET_ACCESS_KEY",
    "${AWS_ACCESS_KEY_ID",
    "${DB_USER",
    "${APP_DB_PASSWORD",
    "${APP_API_KEY",
    "os.getenv",
    "os.environ.get",
}

REMEDIATION_MAP: Dict[str, str] = {
    "openai_api_key": "Remove API keys from source. Inject via APP_API_KEY environment variable managed by your secret store.",
    "aws_access_key_id": "Move AWS credentials into an IAM role or secret manager and reference via environment configuration.",
    "aws_secret_access_key": "Rotate the key immediately and provision it through AWS Secrets Manager or SSM Parameter Store.",
    "password_assignment": "Replace inline passwords with environment variables or vault lookups and rotate the compromised password.",
    "token_assignment": "Store tokens in an encrypted secret storage solution and fetch them at runtime instead of hard-coding.",
}


@dataclass
class Finding:
    file_path: Path
    line_number: int
    secret_type: str
    value_preview: str
    confidence: float

    def to_dict(self) -> Dict[str, object]:
        remediation = REMEDIATION_MAP.get(
            self.secret_type,
            "Rotate the credential and provision it at runtime via your secret management system.",
        )
        normalized_path = str(self.file_path).replace("\\", "/")
        status = "test_fixture_only" if "/tests/" in normalized_path else "requires_attention"
        return {
            "file": normalized_path,
            "line": self.line_number,
            "type": self.secret_type,
            "value_preview": self.value_preview,
            "confidence": round(self.confidence, 2),
            "remediation": remediation,
            "status": status,
        }


def iter_files(root: Path) -> Iterator[Path]:
    """Yield candidate files for scanning under *root*."""

    root = root.resolve()
    excluded = {"__pycache__", "node_modules", "venv", ".venv", ".git"}
    seen: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excluded and not d.startswith(".")]
        current_dir = Path(dirpath)
        if any(part in excluded for part in current_dir.relative_to(root).parts if part):
            continue
        for filename in filenames:
            path = current_dir / filename
            if path.name == "output.json":
                continue
            if path.suffix.lower() in SENSITIVE_EXTENSIONS:
                if path not in seen:
                    seen.add(path)
                    yield path
            yield path


def load_lines(path: Path) -> List[str]:
    text = path.read_text(encoding="utf-8")
    return text.splitlines()


def _is_sanitized(value: str) -> bool:
    return any(sentinel in value for sentinel in SAFE_SENTINELS)


def scan_file(path: Path) -> Iterable[Finding]:
    """Scan an individual file for exposed secrets."""

    lines = load_lines(path)
    for idx, line in enumerate(lines, start=1):
        for secret_type, pattern in PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(0)
                extracted = match.group(1) if match.lastindex else value
                if _is_sanitized(value) or _is_sanitized(extracted):
                    continue
                # Ignore YAML examples referencing environment variables (e.g. ${VAR})
                if ("${" in value and value.endswith("}")) or ("${" in extracted and extracted.endswith("}")):
                    continue
                confidence = 0.9 if secret_type != "password_assignment" else 0.7
                preview = value[:8] + "..." if len(value) > 8 else value
                yield Finding(path, idx, secret_type, preview, confidence)

    # For JSON dictionaries we perform an additional structural scan because
    # formatting may place secrets across multiple lines that pattern matching
    # above might not capture.
    if path.suffix == ".json":
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return
    else:
        return

    for key, value in _walk_items(parsed):
        if not isinstance(value, str):
            continue
        if _is_sanitized(value):
            continue
        lowered = value.lower()
        if key.lower() in {"password", "secret", "token"} and value:
            yield Finding(path, 0, f"{key}_value", value[:8] + "...", 0.8)
        if value.startswith("AKIA") and len(value) == 20:
            yield Finding(path, 0, "aws_access_key_id", value[:8] + "...", 0.9)
        if len(value) == 40 and re.fullmatch(r"[A-Za-z0-9/+=]{40}", value):
            yield Finding(path, 0, "aws_secret_access_key", value[:8] + "...", 0.95)


def _walk_items(data: object, parents: str = "") -> Iterator[tuple[str, object]]:
    if isinstance(data, dict):
        for key, value in data.items():
            dotted = f"{parents}.{key}" if parents else str(key)
            yield from _walk_items(value, dotted)
    elif isinstance(data, list):
        for idx, value in enumerate(data):
            dotted = f"{parents}[{idx}]" if parents else f"[{idx}]"
            yield from _walk_items(value, dotted)
    else:
        yield parents, data


def scan(root: Path | str = Path(".")) -> List[Finding]:
    root_path = Path(root).resolve()
    findings: List[Finding] = []
    unique_files = list(dict.fromkeys(iter_files(root_path)))
    for file_path in unique_files:
        findings.extend(scan_file(file_path))
    return findings


def generate_report(root: Path | str = Path(".")) -> Dict[str, object]:
    root_path = Path(root).resolve()
    findings = scan(root_path)
    baseline_path = root_path / "artifacts" / "hardcoded_secret_baseline.json"
    historical_findings: List[Dict[str, object]] = []
    if baseline_path.exists():
        try:
            data = json.loads(baseline_path.read_text(encoding="utf-8"))
            historical_findings = data.get("historical_findings", [])
        except json.JSONDecodeError:
            historical_findings = []
    return {
        "findings": [finding.to_dict() for finding in findings],
        "historical_findings": historical_findings,
        "summary": {
            "total_findings": len(findings),
            "historical_findings": len(historical_findings),
            "scanned_root": str(root_path).replace("\\", "/"),
        },
    }


def write_report(output_path: Path | str, root: Path | str = Path(".")) -> Dict[str, object]:
    report = generate_report(root)
    output_path = Path(output_path)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


__all__ = [
    "Finding",
    "generate_report",
    "scan",
    "scan_file",
    "write_report",
]
