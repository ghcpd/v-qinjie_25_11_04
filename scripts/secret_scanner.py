"""Simple regex-based secret scanner used for automated checks and tests."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, List


@dataclass
class SecretPattern:
    name: str
    secret_type: str
    regex: re.Pattern[str]
    confidence: float


PATTERNS: List[SecretPattern] = [
    SecretPattern(
        name="OpenAI API key",
        secret_type="API key",
        regex=re.compile(r"sk-[a-zA-Z0-9]{16,64}"),
        confidence=0.9,
    ),
    SecretPattern(
        name="AWS Access Key ID",
        secret_type="AWS access key",
        regex=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        confidence=0.95,
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        secret_type="AWS secret key",
        regex=re.compile(r"(?<![A-Z0-9])[A-Za-z0-9/+=]{40}(?![A-Z0-9])"),
        confidence=0.85,
    ),
    SecretPattern(
        name="Generic password assignment",
        secret_type="password",
        regex=re.compile(r"password\s*[:=]\s*['\"]?(?!\$\{)[^'\"\s]{8,}"),
        confidence=0.7,
    ),
]


PLACEHOLDER_TOKENS = {"<REDACTED>", "<redacted>"}


def _should_ignore(match: str) -> bool:
    if "${" in match:
        return True
    if match in PLACEHOLDER_TOKENS:
        return True
    return False


def scan_text(text: str, *, source: str = "<memory>") -> List[dict]:
    findings: List[dict] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for pattern in PATTERNS:
            for match in pattern.regex.finditer(line):
                candidate = match.group(0)
                if _should_ignore(candidate):
                    continue
                findings.append(
                    {
                        "file": source,
                        "line": line_number,
                        "secret_type": pattern.secret_type,
                        "description": pattern.name,
                        "match": candidate,
                        "confidence": pattern.confidence,
                    }
                )
    return findings


def scan_file(path: Path) -> List[dict]:
    return scan_text(path.read_text(encoding="utf-8"), source=str(path))


def scan_paths(paths: Iterable[Path]) -> List[dict]:
    findings: List[dict] = []
    for path in paths:
        if path.is_file():
            findings.extend(scan_file(path))
        elif path.is_dir():
            findings.extend(scan_paths(p for p in path.rglob("*") if p.is_file()))
    return findings


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan files for potential plaintext secrets.")
    parser.add_argument("paths", nargs="+", help="Files or directories to scan.")
    parser.add_argument("--output", "-o", help="Optional path to write JSON results.")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    target_paths = [Path(p) for p in args.paths]
    findings = scan_paths(target_paths)
    payload = {"findings": findings}
    if args.output:
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
