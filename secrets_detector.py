#!/usr/bin/env python3
"""
Secrets Detection and Assessment Tool
Cybersecurity module for detecting hard-coded credentials and sensitive information
"""

import re
import os
import json
import yaml
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Any


class SecretsDetector:
    """Comprehensive secrets detection engine"""
    
    def __init__(self):
        # Define regex patterns for various secret types
        self.secret_patterns = {
            'api_key': [
                r'(?i)api[_-]?key[\'"\s]*[:=][\'"\s]*([a-zA-Z0-9\-_]{16,})',
                r'(?i)secret[_-]?key[\'"\s]*[:=][\'"\s]*([a-zA-Z0-9\-_]{16,})',
                r'sk-[a-zA-Z0-9]{20,}',  # OpenAI style
                r'AIza[0-9A-Za-z\-_]{35}',  # Google API
            ],
            'aws_access_key': [
                r'AKIA[0-9A-Z]{16}',
                r'(?i)aws[_-]?access[_-]?key[_-]?id[\'"\s]*[:=][\'"\s]*([A-Z0-9]{20})',
            ],
            'aws_secret_key': [
                r'(?i)aws[_-]?secret[_-]?access[_-]?key[\'"\s]*[:=][\'"\s]*([A-Za-z0-9/+=]{40})',
                r'[A-Za-z0-9/+=]{40}',  # Generic 40-char base64
            ],
            'password': [
                r'(?i)password[\'"\s]*[:=][\'"\s]*([^\s\'"]{6,})',
                r'(?i)passwd[\'"\s]*[:=][\'"\s]*([^\s\'"]{6,})',
                r'(?i)pwd[\'"\s]*[:=][\'"\s]*([^\s\'"]{6,})',
            ],
            'database_url': [
                r'(?i)(?:mysql|postgres|mongodb)://[^\s\'"]+',
                r'(?i)database[_-]?url[\'"\s]*[:=][\'"\s]*([^\s\'"]+)',
            ],
            'jwt_token': [
                r'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*',
            ],
            'ssh_private_key': [
                r'-----BEGIN (RSA |OPENSSH |DSA |EC |PGP )?PRIVATE KEY-----',
            ],
            'github_token': [
                r'ghp_[A-Za-z0-9]{36}',
                r'gho_[A-Za-z0-9]{36}',
                r'ghu_[A-Za-z0-9]{36}',
            ],
            'slack_token': [
                r'xox[baprs]-[A-Za-z0-9\-]+',
            ],
            'generic_secret': [
                r'(?i)(?:secret|token|key)[\'"\s]*[:=][\'"\s]*([a-zA-Z0-9\-_]{16,})',
            ]
        }
        
        self.findings = []
        self.confidence_weights = {
            'api_key': 0.9,
            'aws_access_key': 0.95,
            'aws_secret_key': 0.85,
            'password': 0.8,
            'database_url': 0.9,
            'jwt_token': 0.95,
            'ssh_private_key': 0.99,
            'github_token': 0.95,
            'slack_token': 0.95,
            'generic_secret': 0.7
        }

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Scan a single file for secrets"""
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.splitlines()
                
            for line_num, line in enumerate(lines, 1):
                for secret_type, patterns in self.secret_patterns.items():
                    for pattern in patterns:
                        matches = re.finditer(pattern, line)
                        for match in matches:
                            # Extract the secret value
                            secret_value = match.group(1) if match.groups() else match.group(0)
                            
                            # Calculate confidence score
                            confidence = self._calculate_confidence(secret_type, secret_value, line)
                            
                            finding = {
                                'file': file_path,
                                'line_number': line_num,
                                'secret_type': secret_type,
                                'secret_value': secret_value,
                                'line_content': line.strip(),
                                'confidence_score': confidence,
                                'start_pos': match.start(),
                                'end_pos': match.end()
                            }
                            findings.append(finding)
                            
        except Exception as e:
            print(f"Error scanning file {file_path}: {str(e)}")
            
        return findings

    def _calculate_confidence(self, secret_type: str, secret_value: str, line_content: str) -> float:
        """Calculate confidence score for detected secret"""
        base_confidence = self.confidence_weights.get(secret_type, 0.5)
        
        # Adjust confidence based on context
        if any(word in line_content.lower() for word in ['example', 'sample', 'test', 'dummy', 'placeholder']):
            base_confidence *= 0.3
        
        # Adjust based on secret value characteristics
        if len(secret_value) < 8:
            base_confidence *= 0.7
        elif len(secret_value) > 50:
            base_confidence *= 1.1
            
        # Check for common test values
        test_values = ['test', 'example', 'sample', 'dummy', '123456', 'password']
        if any(test_val in secret_value.lower() for test_val in test_values):
            base_confidence *= 0.4
            
        return min(1.0, base_confidence)

    def scan_directory(self, directory: str, extensions: List[str] = None) -> List[Dict[str, Any]]:
        """Scan all files in directory for secrets"""
        if extensions is None:
            extensions = ['.py', '.yaml', '.yml', '.json', '.env', '.ini', '.cfg', '.conf', '.txt']
            
        all_findings = []
        directory_path = Path(directory)
        
        for file_path in directory_path.rglob('*'):
            if file_path.is_file() and file_path.suffix.lower() in extensions:
                # Skip git and other system directories
                if '.git' in file_path.parts or '__pycache__' in file_path.parts:
                    continue
                    
                findings = self.scan_file(str(file_path))
                all_findings.extend(findings)
                
        return all_findings

    def redact_secrets(self, findings: List[Dict[str, Any]]) -> Dict[str, str]:
        """Create redacted versions of files with secrets masked"""
        redacted_files = {}
        
        # Group findings by file
        files_with_secrets = {}
        for finding in findings:
            file_path = finding['file']
            if file_path not in files_with_secrets:
                files_with_secrets[file_path] = []
            files_with_secrets[file_path].append(finding)
        
        for file_path, file_findings in files_with_secrets.items():
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # Sort findings by position (reverse order to maintain positions)
                file_findings.sort(key=lambda x: x['start_pos'], reverse=True)
                
                redacted_content = content
                for finding in file_findings:
                    secret_value = finding['secret_value']
                    redacted_value = f"<REDACTED_{finding['secret_type'].upper()}>"
                    
                    # Replace the secret in the content
                    redacted_content = redacted_content.replace(secret_value, redacted_value)
                
                redacted_files[file_path] = redacted_content
                
            except Exception as e:
                print(f"Error redacting file {file_path}: {str(e)}")
        
        return redacted_files

    def generate_environment_suggestions(self, findings: List[Dict[str, Any]]) -> Dict[str, str]:
        """Generate environment variable suggestions for detected secrets"""
        suggestions = {}
        
        for finding in findings:
            secret_type = finding['secret_type']
            file_name = os.path.basename(finding['file'])
            
            # Generate environment variable name
            if secret_type == 'api_key':
                env_var = 'API_KEY'
            elif secret_type == 'aws_access_key':
                env_var = 'AWS_ACCESS_KEY_ID'
            elif secret_type == 'aws_secret_key':
                env_var = 'AWS_SECRET_ACCESS_KEY'
            elif secret_type == 'password':
                env_var = 'DB_PASSWORD'
            else:
                env_var = f"{secret_type.upper()}_SECRET"
            
            suggestions[finding['secret_value']] = env_var
            
        return suggestions

    def generate_report(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate comprehensive security assessment report"""
        report = {
            'scan_timestamp': datetime.now().isoformat(),
            'total_secrets_found': len(findings),
            'files_affected': len(set(f['file'] for f in findings)),
            'severity_breakdown': self._get_severity_breakdown(findings),
            'secret_types_found': list(set(f['secret_type'] for f in findings)),
            'findings': [],
            'remediation_recommendations': self._get_remediation_recommendations(findings),
            'overall_risk_score': self._calculate_overall_risk(findings)
        }
        
        # Process each finding
        for finding in findings:
            report_finding = {
                'file_name': os.path.basename(finding['file']),
                'file_path': finding['file'],
                'line_number': finding['line_number'],
                'secret_type': finding['secret_type'],
                'confidence_score': round(finding['confidence_score'], 2),
                'severity': self._get_severity(finding['confidence_score']),
                'line_content_preview': finding['line_content'][:100] + '...' if len(finding['line_content']) > 100 else finding['line_content']
            }
            report['findings'].append(report_finding)
        
        return report

    def _get_severity_breakdown(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Get breakdown of findings by severity"""
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        
        for finding in findings:
            severity = self._get_severity(finding['confidence_score'])
            severity_counts[severity] += 1
            
        return severity_counts

    def _get_severity(self, confidence_score: float) -> str:
        """Determine severity based on confidence score"""
        if confidence_score >= 0.9:
            return 'critical'
        elif confidence_score >= 0.7:
            return 'high'
        elif confidence_score >= 0.5:
            return 'medium'
        else:
            return 'low'

    def _calculate_overall_risk(self, findings: List[Dict[str, Any]]) -> float:
        """Calculate overall risk score"""
        if not findings:
            return 0.0
            
        total_score = sum(f['confidence_score'] for f in findings)
        avg_confidence = total_score / len(findings)
        
        # Factor in number of secrets and types
        unique_types = len(set(f['secret_type'] for f in findings))
        risk_multiplier = min(1.5, 1 + (unique_types * 0.1))
        
        return min(10.0, avg_confidence * 10 * risk_multiplier)

    def _get_remediation_recommendations(self, findings: List[Dict[str, Any]]) -> List[str]:
        """Generate remediation recommendations"""
        recommendations = [
            "Remove all hard-coded secrets from source code immediately",
            "Implement environment variables for sensitive configuration",
            "Use a secrets management system (e.g., AWS Secrets Manager, HashiCorp Vault)",
            "Add secrets scanning to your CI/CD pipeline",
            "Rotate all exposed credentials",
            "Review git history for previously committed secrets",
            "Implement proper .gitignore rules for sensitive files",
            "Use encrypted configuration files where environment variables aren't feasible"
        ]
        
        secret_types = set(f['secret_type'] for f in findings)
        
        if 'aws_access_key' in secret_types or 'aws_secret_key' in secret_types:
            recommendations.append("Use AWS IAM roles instead of access keys where possible")
            
        if 'ssh_private_key' in secret_types:
            recommendations.append("Store SSH keys in secure key management systems")
            
        if 'jwt_token' in secret_types:
            recommendations.append("Implement proper JWT token rotation and validation")
            
        return recommendations


if __name__ == "__main__":
    detector = SecretsDetector()
    current_dir = os.path.dirname(os.path.abspath(__file__))
    findings = detector.scan_directory(current_dir)
    
    print(f"Found {len(findings)} potential secrets")
    for finding in findings:
        print(f"  {finding['file']}:{finding['line_number']} - {finding['secret_type']} (confidence: {finding['confidence_score']:.2f})")
    
    # Generate report
    report = detector.generate_report(findings)
    
    # Save report
    with open('security_assessment_report.json', 'w') as f:
        json.dump(report, f, indent=2)
        
    print("\nDetailed report saved to security_assessment_report.json")