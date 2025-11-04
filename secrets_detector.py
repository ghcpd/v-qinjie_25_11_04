#!/usr/bin/env python3
"""
Cybersecurity Secrets Detection and Remediation Tool
Detects, redacts, and reports on exposed secrets in source code.
"""

import os
import re
import json
import yaml
from typing import Dict, List, Tuple, Any
from dataclasses import dataclass, asdict
from pathlib import Path
import argparse


@dataclass
class SecretFinding:
    """Represents a detected secret in the codebase."""
    file_path: str
    line_number: int
    line_content: str
    secret_type: str
    confidence_score: float
    start_pos: int
    end_pos: int
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return asdict(self)


class SecretsDetector:
    """Main class for detecting secrets in code files."""
    
    def __init__(self):
        # Regex patterns for different types of secrets
        self.patterns = {
            'api_key': [
                re.compile(r'(?i)api[_-]?key\s*[:=]\s*[\'"]([a-zA-Z0-9_\-]{20,})[\'"]', re.IGNORECASE),
                re.compile(r'(?i)[\'"]sk-[a-zA-Z0-9]{20,}[\'"]'),
                re.compile(r'(?i)[\'"]AIza[0-9A-Za-z\-_]{35}[\'"]'),  # Google API Key
            ],
            'aws_access_key': [
                re.compile(r'(?i)access[_-]?key[_-]?id\s*[:=]\s*[\'"]?(AKIA[0-9A-Z]{16})[\'"]?', re.IGNORECASE),
                re.compile(r'(?i)[\'"]AKIA[0-9A-Z]{16}[\'"]'),
            ],
            'aws_secret_key': [
                re.compile(r'(?i)secret[_-]?access[_-]?key\s*[:=]\s*[\'"]?([A-Za-z0-9/+=]{40})[\'"]?', re.IGNORECASE),
                re.compile(r'(?i)[\'"]([A-Za-z0-9/+=]{40})[\'"]'),
            ],
            'password': [
                re.compile(r'(?i)password\s*[:=]\s*[\'"]?([^\'"\s]{6,})[\'"]?', re.IGNORECASE),
                re.compile(r'(?i)passwd\s*[:=]\s*[\'"]?([^\'"\s]{6,})[\'"]?', re.IGNORECASE),
                re.compile(r'(?i)pwd\s*[:=]\s*[\'"]?([^\'"\s]{6,})[\'"]?', re.IGNORECASE),
            ],
            'private_key': [
                re.compile(r'-----BEGIN\s+(?:RSA\s+)?PRIVATE KEY-----'),
                re.compile(r'-----BEGIN\s+OPENSSH\s+PRIVATE KEY-----'),
            ],
            'jwt_token': [
                re.compile(r'(?i)[\'"]eyJ[A-Za-z0-9_/+\-=]+\.[A-Za-z0-9_/+\-=]+\.[A-Za-z0-9_/+\-=]*[\'"]'),
            ],
            'github_token': [
                re.compile(r'(?i)[\'"]ghp_[A-Za-z0-9]{36}[\'"]'),
                re.compile(r'(?i)[\'"]github_pat_[A-Za-z0-9_]{82}[\'"]'),
            ],
            'database_url': [
                re.compile(r'(?i)(?:mysql|postgresql|postgres)://[^\s\'"\<\>]+:[^\s\'"\<\>]+@[^\s\'"\<\>]+'),
            ],
            'slack_token': [
                re.compile(r'(?i)[\'"]xox[bpoa]-[0-9]{12}-[0-9]{12}-[A-Za-z0-9]{24}[\'"]'),
            ],
        }
        
        # High entropy strings that might be secrets
        self.entropy_threshold = 4.5
        
    def calculate_entropy(self, string: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not string:
            return 0
        
        entropy = 0
        for x in range(256):
            p_x = float(string.count(chr(x))) / len(string)
            if p_x > 0:
                entropy += - p_x * log2(p_x)
        return entropy
    
    def detect_high_entropy_strings(self, line: str) -> List[Tuple[str, int, int]]:
        """Detect high entropy strings that might be secrets."""
        # Look for quoted strings with high entropy
        import math
        
        def log2(x):
            return math.log(x) / math.log(2)
        
        pattern = re.compile(r'[\'"]([A-Za-z0-9+/=]{20,})[\'"]')
        results = []
        
        for match in pattern.finditer(line):
            secret = match.group(1)
            entropy = 0
            if secret:
                char_counts = {}
                for char in secret:
                    char_counts[char] = char_counts.get(char, 0) + 1
                
                for count in char_counts.values():
                    p = count / len(secret)
                    entropy -= p * log2(p)
            
            if entropy > self.entropy_threshold:
                results.append((secret, match.start(1), match.end(1)))
        
        return results
    
    def scan_file(self, file_path: str) -> List[SecretFinding]:
        """Scan a single file for secrets."""
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"Error reading {file_path}: {e}")
            return findings
        
        for line_num, line in enumerate(lines, 1):
            line = line.rstrip('\n\r')
            
            # Check against all patterns
            for secret_type, patterns in self.patterns.items():
                for pattern in patterns:
                    matches = pattern.finditer(line)
                    for match in matches:
                        confidence = self._calculate_confidence(secret_type, match.group(0), line)
                        
                        finding = SecretFinding(
                            file_path=file_path,
                            line_number=line_num,
                            line_content=line,
                            secret_type=secret_type,
                            confidence_score=confidence,
                            start_pos=match.start(),
                            end_pos=match.end()
                        )
                        findings.append(finding)
            
            # Check for high entropy strings
            high_entropy_strings = self.detect_high_entropy_strings(line)
            for secret, start, end in high_entropy_strings:
                finding = SecretFinding(
                    file_path=file_path,
                    line_number=line_num,
                    line_content=line,
                    secret_type='high_entropy_string',
                    confidence_score=0.7,
                    start_pos=start,
                    end_pos=end
                )
                findings.append(finding)
        
        return findings
    
    def _calculate_confidence(self, secret_type: str, match_text: str, line: str) -> float:
        """Calculate confidence score for a detected secret."""
        base_confidence = 0.8
        
        # Increase confidence for specific patterns
        if secret_type == 'aws_access_key' and match_text.startswith('AKIA'):
            base_confidence = 0.95
        elif secret_type == 'api_key' and 'sk-' in match_text:
            base_confidence = 0.95
        elif secret_type == 'private_key':
            base_confidence = 0.99
        
        # Decrease confidence for test/example patterns
        if any(word in line.lower() for word in ['test', 'example', 'demo', 'sample', 'fake']):
            base_confidence *= 0.6
        
        # Decrease confidence for variable names that suggest placeholders
        if any(word in line.lower() for word in ['placeholder', 'your_key', 'insert_key']):
            base_confidence *= 0.3
        
        return min(1.0, max(0.1, base_confidence))
    
    def scan_directory(self, directory: str, file_extensions: List[str] = None) -> List[SecretFinding]:
        """Scan all files in a directory for secrets."""
        if file_extensions is None:
            file_extensions = ['.py', '.yaml', '.yml', '.json', '.env', '.txt', '.md', '.js', '.ts', '.java', '.go']
        
        findings = []
        for root, dirs, files in os.walk(directory):
            # Skip common directories that shouldn't contain secrets
            dirs[:] = [d for d in dirs if d not in ['.git', '__pycache__', 'node_modules', '.venv', 'venv']]
            
            for file in files:
                file_path = os.path.join(root, file)
                _, ext = os.path.splitext(file)
                
                if ext.lower() in file_extensions or file.startswith('.env'):
                    file_findings = self.scan_file(file_path)
                    findings.extend(file_findings)
        
        return findings


class SecretsRedactor:
    """Class for redacting detected secrets from files."""
    
    def __init__(self):
        self.redaction_placeholder = "<REDACTED>"
    
    def redact_secrets(self, findings: List[SecretFinding], min_confidence: float = 0.5) -> Dict[str, str]:
        """Redact secrets from files and return modified content."""
        files_content = {}
        
        # Group findings by file
        files_findings = {}
        for finding in findings:
            if finding.confidence_score >= min_confidence:
                if finding.file_path not in files_findings:
                    files_findings[finding.file_path] = []
                files_findings[finding.file_path].append(finding)
        
        # Process each file
        for file_path, file_findings in files_findings.items():
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                
                # Sort findings by line number and position (reverse order for safe replacement)
                file_findings.sort(key=lambda x: (x.line_number, x.start_pos), reverse=True)
                
                # Apply redactions
                for finding in file_findings:
                    line_idx = finding.line_number - 1
                    if 0 <= line_idx < len(lines):
                        line = lines[line_idx]
                        # Replace the secret with placeholder
                        redacted_line = (
                            line[:finding.start_pos] + 
                            self.redaction_placeholder + 
                            line[finding.end_pos:]
                        )
                        lines[line_idx] = redacted_line
                
                files_content[file_path] = ''.join(lines)
                
            except Exception as e:
                print(f"Error processing {file_path}: {e}")
        
        return files_content
    
    def save_redacted_files(self, redacted_content: Dict[str, str], output_dir: str = "redacted"):
        """Save redacted files to output directory."""
        os.makedirs(output_dir, exist_ok=True)
        
        for file_path, content in redacted_content.items():
            # Create relative path structure in output directory
            rel_path = os.path.relpath(file_path)
            output_path = os.path.join(output_dir, rel_path)
            
            # Create directories if needed
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(content)


class SecurityReporter:
    """Class for generating security reports."""
    
    def generate_report(self, findings: List[SecretFinding], scan_path: str) -> Dict[str, Any]:
        """Generate a comprehensive security report."""
        report = {
            "scan_timestamp": "",
            "scan_path": scan_path,
            "summary": {
                "total_files_scanned": 0,
                "total_secrets_found": len(findings),
                "high_confidence_secrets": len([f for f in findings if f.confidence_score >= 0.8]),
                "secret_types_found": list(set(f.secret_type for f in findings))
            },
            "findings": [],
            "recommendations": self._get_recommendations(findings),
            "remediation_steps": self._get_remediation_steps()
        }
        
        # Add timestamp
        from datetime import datetime
        report["scan_timestamp"] = datetime.now().isoformat()
        
        # Count files scanned
        scanned_files = set(f.file_path for f in findings)
        report["summary"]["total_files_scanned"] = len(scanned_files)
        
        # Add detailed findings
        for finding in findings:
            report["findings"].append(finding.to_dict())
        
        return report
    
    def _get_recommendations(self, findings: List[SecretFinding]) -> List[str]:
        """Generate recommendations based on findings."""
        recommendations = [
            "Use environment variables for all sensitive configuration values",
            "Implement a secure secret management system (e.g., HashiCorp Vault, AWS Secrets Manager)",
            "Add .env files to .gitignore to prevent accidental commits",
            "Use encrypted configuration files with secure key management",
            "Implement pre-commit hooks to scan for secrets before commits",
            "Regularly rotate all API keys and passwords",
            "Use service accounts and IAM roles instead of hardcoded credentials where possible"
        ]
        
        secret_types = set(f.secret_type for f in findings)
        
        if 'aws_access_key' in secret_types or 'aws_secret_key' in secret_types:
            recommendations.append("Use AWS IAM roles and instance profiles instead of hardcoded AWS credentials")
        
        if 'private_key' in secret_types:
            recommendations.append("Store private keys securely and never commit them to version control")
        
        if 'database_url' in secret_types:
            recommendations.append("Use connection pooling and secure credential management for database connections")
        
        return recommendations
    
    def _get_remediation_steps(self) -> List[str]:
        """Get general remediation steps."""
        return [
            "1. Immediately revoke and rotate all exposed credentials",
            "2. Update applications to use environment variables or secret management systems",
            "3. Remove credentials from version control history using tools like git-filter-branch or BFG",
            "4. Implement automated secret scanning in CI/CD pipelines",
            "5. Conduct security training for development team on secure coding practices",
            "6. Establish secure development lifecycle (SDLC) processes",
            "7. Regular security audits and penetration testing"
        ]
    
    def save_report(self, report: Dict[str, Any], output_file: str = "security_report.json"):
        """Save the security report to a JSON file."""
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)


def main():
    """Main function to run the secrets detection tool."""
    parser = argparse.ArgumentParser(description='Cybersecurity Secrets Detection and Remediation Tool')
    parser.add_argument('--scan-path', default='.', help='Path to scan for secrets')
    parser.add_argument('--redact', action='store_true', help='Create redacted versions of files')
    parser.add_argument('--output-dir', default='redacted', help='Output directory for redacted files')
    parser.add_argument('--report', default='security_report.json', help='Output file for security report')
    parser.add_argument('--min-confidence', type=float, default=0.5, help='Minimum confidence threshold for reporting')
    
    args = parser.parse_args()
    
    print("[*] Starting secrets detection scan...")
    
    # Initialize components
    detector = SecretsDetector()
    redactor = SecretsRedactor()
    reporter = SecurityReporter()
    
    # Scan for secrets
    findings = detector.scan_directory(args.scan_path)
    
    # Filter by confidence
    filtered_findings = [f for f in findings if f.confidence_score >= args.min_confidence]
    
    print(f"[+] Scan complete! Found {len(filtered_findings)} secrets with confidence >= {args.min_confidence}")
    
    # Generate report
    report = reporter.generate_report(filtered_findings, args.scan_path)
    reporter.save_report(report, args.report)
    print(f"[+] Security report saved to {args.report}")
    
    # Redact secrets if requested
    if args.redact:
        redacted_content = redactor.redact_secrets(filtered_findings, args.min_confidence)
        redactor.save_redacted_files(redacted_content, args.output_dir)
        print(f"[+] Redacted files saved to {args.output_dir}/")
    
    # Print summary
    print("\n" + "="*50)
    print("SECURITY SCAN SUMMARY")
    print("="*50)
    print(f"Files scanned: {report['summary']['total_files_scanned']}")
    print(f"Secrets found: {report['summary']['total_secrets_found']}")
    print(f"High confidence: {report['summary']['high_confidence_secrets']}")
    print(f"Secret types: {', '.join(report['summary']['secret_types_found'])}")
    
    if filtered_findings:
        print("\n[!] CRITICAL: Secrets detected in your codebase!")
        print("Please review the security report and take immediate action.")
        return 1
    else:
        print("\n[+] No secrets detected. Your codebase looks secure!")
        return 0


if __name__ == "__main__":
    exit(main())