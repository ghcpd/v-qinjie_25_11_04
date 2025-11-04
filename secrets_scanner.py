"""
Cybersecurity Secrets Scanner
Detects various types of hardcoded secrets in source code files
"""

import re
import os
import json
from typing import Dict, List, Tuple
from dataclasses import dataclass
from enum import Enum

class SecretType(Enum):
    API_KEY = "API Key"
    PASSWORD = "Password"
    AWS_ACCESS_KEY = "AWS Access Key"
    AWS_SECRET_KEY = "AWS Secret Key"
    PRIVATE_KEY = "Private Key"
    JWT_TOKEN = "JWT Token"
    DATABASE_URL = "Database URL"
    GENERIC_SECRET = "Generic Secret"

@dataclass
class SecretDetection:
    file_path: str
    line_number: int
    secret_type: SecretType
    matched_text: str
    confidence_score: float
    context: str
    variable_name: str = ""

class SecretsScanner:
    def __init__(self):
        self.patterns = {
            # API Keys - OpenAI, generic sk- patterns
            SecretType.API_KEY: [
                (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*[\'\"]?(sk-[a-zA-Z0-9\-]{10,})[\'\"]?(.*)', 0.95),
                (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*[\'\"]?((?:AIza|AKIA|ya29\.)[a-zA-Z0-9\-_]{16,})[\'\"]?(.*)', 0.90),
                (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*[\'\"]?((?:xoxb-|xoxp-)[a-zA-Z0-9\-]{32,})[\'\"]?(.*)', 0.90),
                (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*[\'\"]?(rk_live_[a-zA-Z0-9]{18,})[\'\"]?(.*)', 0.90),
                (r'(sk-[a-zA-Z0-9\-]{10,})', 0.85),
            ],
            
            # Passwords
            SecretType.PASSWORD: [
                (r'(?i)(?:password|pwd|pass)\s*[=:]\s*[\'\"]?((?![\'\"$]).{8,})[\'\"]?(.*)', 0.85),
                (r'(?i)(?:db_password|database_password)\s*[=:]\s*[\'\"]?((?![\'\"$]).{6,})[\'\"]?(.*)', 0.90),
            ],
            
            # AWS Keys
            SecretType.AWS_ACCESS_KEY: [
                (r'(?i)(?:aws_access_key_id|access_key_id)\s*[=:]\s*[\'\"]?(AKIA[A-Z0-9]{16})[\'\"]?(.*)', 0.95),
                (r'(AKIA[A-Z0-9]{16})', 0.80),
            ],
            
            SecretType.AWS_SECRET_KEY: [
                (r'(?i)(?:aws_secret_access_key|secret_access_key)\s*[=:]\s*[\'\"]?((?![\'\"$]).{40})[\'\"]?(.*)', 0.90),
                (r'(?i)secret_access_key.*?[\'\"]?((?![\'\"$])[a-zA-Z0-9/+=]{40})[\'\"]?(.*)', 0.85),
            ],
            
            # Private Keys
            SecretType.PRIVATE_KEY: [
                (r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----.*?-----END\s+(RSA\s+)?PRIVATE\s+KEY-----', 0.98),
                (r'(?i)(?:private[_-]?key)\s*[=:]\s*[\'\"]((?![\'\"$]).{64,})[\'\"](.*)', 0.80),
            ],
            
            # JWT Tokens
            SecretType.JWT_TOKEN: [
                (r'(?i)(?:jwt|token)\s*[=:]\s*[\'\"](eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+)[\'\"](.*)', 0.90),
            ],
            
            # Database URLs
            SecretType.DATABASE_URL: [
                (r'(?i)(?:database_url|db_url)\s*[=:]\s*[\'\"]((?:postgresql|mysql|mongodb)://[^\'\"]+)[\'\"](.*)', 0.95),
            ],
            
            # Generic secrets (high entropy strings)
            SecretType.GENERIC_SECRET: [
                (r'(?i)(?:secret|key|token)\s*[=:]\s*[\'\"]((?![\'\"$])[a-zA-Z0-9\-_/+=]{20,})[\'\"](.*)', 0.70),
            ]
        }
    
    def calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string"""
        import math
        if not text:
            return 0
        
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0
        for count in char_counts.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def scan_file(self, file_path: str) -> List[SecretDetection]:
        """Scan a single file for secrets"""
        detections = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
                lines = file.readlines()
                
            for line_num, line in enumerate(lines, 1):
                line_stripped = line.strip()
                
                for secret_type, patterns in self.patterns.items():
                    for pattern, base_confidence in patterns:
                        matches = re.finditer(pattern, line, re.MULTILINE | re.DOTALL)
                        
                        for match in matches:
                            raw_match = match.group(1) if match.groups() else match.group(0)
                            matched_text = raw_match.strip().strip('\'"')
                            
                            # Skip obvious false positives
                            if self._is_false_positive(matched_text, secret_type):
                                continue
                            
                            # Adjust confidence based on entropy and context
                            confidence = self._calculate_confidence(matched_text, base_confidence, line_stripped)
                            
                            # Extract variable name if possible
                            var_name = self._extract_variable_name(line_stripped)
                            
                            detection = SecretDetection(
                                file_path=file_path,
                                line_number=line_num,
                                secret_type=secret_type,
                                matched_text=matched_text,
                                confidence_score=confidence,
                                context=line_stripped,
                                variable_name=var_name
                            )
                            
                            detections.append(detection)
            
        except Exception as e:
            print(f"Error scanning file {file_path}: {str(e)}")
        
        return detections
    
    def _is_false_positive(self, text: str, secret_type: SecretType) -> bool:
        """Check if the detected text is likely a false positive"""
        false_positive_patterns = [
            'test', 'dummy', 'placeholder', 'sample',
            'your_key_here', 'insert_key', 'replace_with',
            '123456', 'password', 'changeme'
        ]
        
        text_lower = text.lower()
        return any(fp in text_lower for fp in false_positive_patterns)
    
    def _calculate_confidence(self, text: str, base_confidence: float, context: str) -> float:
        """Calculate confidence score based on text entropy and context"""
        entropy = self.calculate_entropy(text)
        
        # Adjust confidence based on entropy
        if entropy > 4.0:  # High entropy suggests real secret
            confidence_boost = 0.1
        elif entropy < 2.0:  # Low entropy suggests false positive
            confidence_boost = -0.2
        else:
            confidence_boost = 0
        
        # Adjust confidence based on context
        if any(word in context.lower() for word in ['env', 'config', 'settings']):
            confidence_boost += 0.05
        
        return min(1.0, max(0.0, base_confidence + confidence_boost))
    
    def _extract_variable_name(self, line: str) -> str:
        """Extract variable name from assignment line"""
        match = re.match(r'\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*[=:]', line)
        return match.group(1) if match else ""
    
    def scan_directory(self, directory: str, file_extensions: List[str] = None) -> List[SecretDetection]:
        """Scan all files in a directory for secrets"""
        if file_extensions is None:
            file_extensions = ['.py', '.yaml', '.yml', '.json', '.env', '.conf', '.config']
        
        detections = []
        
        for root, dirs, files in os.walk(directory):
            # Skip hidden directories and common build/dependency directories
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ['node_modules', '__pycache__', 'venv', 'env']]
            
            for file in files:
                if any(file.endswith(ext) for ext in file_extensions):
                    file_path = os.path.join(root, file)
                    file_detections = self.scan_file(file_path)
                    detections.extend(file_detections)
        
        return detections
    
    def generate_report(self, detections: List[SecretDetection]) -> Dict:
        """Generate a comprehensive security report"""
        report = {
            "scan_summary": {
                "total_files_scanned": len(set(d.file_path for d in detections)),
                "total_secrets_found": len(detections),
                "high_confidence_secrets": len([d for d in detections if d.confidence_score >= 0.8]),
                "secret_types_found": list(set(d.secret_type.value for d in detections))
            },
            "findings": [],
            "remediation_recommendations": self._get_remediation_recommendations(),
            "scan_timestamp": __import__('datetime').datetime.now().isoformat()
        }
        
        for detection in detections:
            finding = {
                "file_path": detection.file_path,
                "line_number": detection.line_number,
                "secret_type": detection.secret_type.value,
                "confidence_score": detection.confidence_score,
                "variable_name": detection.variable_name,
                "context": detection.context,
                "remediation": self._get_specific_remediation(detection)
            }
            report["findings"].append(finding)
        
        return report
    
    def _get_remediation_recommendations(self) -> List[str]:
        """Get general remediation recommendations"""
        return [
            "Replace hardcoded secrets with environment variables",
            "Use a secrets management system (e.g., AWS Secrets Manager, HashiCorp Vault)",
            "Implement secret scanning in CI/CD pipelines",
            "Use .env files for local development (and add to .gitignore)",
            "Rotate any exposed secrets immediately",
            "Implement proper access controls and least privilege principles",
            "Regularly audit and scan for secrets in code repositories"
        ]
    
    def _get_specific_remediation(self, detection: SecretDetection) -> str:
        """Get specific remediation for a detected secret"""
        remediation_map = {
            SecretType.API_KEY: f"Replace with os.environ.get('{detection.variable_name.upper()}_API_KEY')",
            SecretType.PASSWORD: f"Replace with os.environ.get('{detection.variable_name.upper()}_PASSWORD')",
            SecretType.AWS_ACCESS_KEY: "Use AWS IAM roles or environment variables for AWS credentials",
            SecretType.AWS_SECRET_KEY: "Use AWS IAM roles or environment variables for AWS credentials",
            SecretType.PRIVATE_KEY: "Store private keys in secure key management systems",
            SecretType.JWT_TOKEN: "Generate JWT tokens dynamically, never hardcode them",
            SecretType.DATABASE_URL: "Use environment variables for database connection strings",
            SecretType.GENERIC_SECRET: "Replace with environment variable or secure configuration"
        }
        
        return remediation_map.get(detection.secret_type, "Replace with secure configuration management")