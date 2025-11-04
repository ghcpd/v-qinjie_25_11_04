#!/usr/bin/env python3
"""
Cybersecurity Secrets Scanner - Main Application
Orchestrates scanning, remediation, and reporting of secrets in codebases
"""

import argparse
import json
import os
import sys
from datetime import datetime
from typing import List, Dict

try:
    from colorama import init, Fore, Style
    init()  # Initialize colorama for Windows
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False

from secrets_scanner import SecretsScanner, SecretDetection
from remediation import SecretsRemediator

class SecurityScanner:
    def __init__(self):
        self.scanner = SecretsScanner()
        self.remediator = SecretsRemediator()
        self.report_file = "output.json"
        self.remediation_report_file = "remediation_report.json"
    
    def print_colored(self, text: str, color: str = "white"):
        """Print colored text if colorama is available"""
        if COLORS_AVAILABLE:
            color_map = {
                "red": Fore.RED,
                "green": Fore.GREEN,
                "yellow": Fore.YELLOW,
                "blue": Fore.BLUE,
                "cyan": Fore.CYAN,
                "magenta": Fore.MAGENTA,
                "white": Fore.WHITE,
                "bright_red": Fore.LIGHTRED_EX,
                "bright_green": Fore.LIGHTGREEN_EX,
                "bright_yellow": Fore.LIGHTYELLOW_EX,
            }
            print(f"{color_map.get(color, Fore.WHITE)}{text}{Style.RESET_ALL}")
        else:
            print(text)
    
    def print_banner(self):
        """Print application banner"""
        banner = """
╔═══════════════════════════════════════════════════════════════╗
║               🔒 CYBERSECURITY SECRETS SCANNER 🔒              ║
║                                                               ║
║   Detect • Remediate • Secure • Report                       ║
║   Advanced Secret Detection and Remediation Tool             ║
╚═══════════════════════════════════════════════════════════════╝
"""
        self.print_colored(banner, "cyan")
    
    def scan_for_secrets(self, target_path: str, file_extensions: List[str] = None) -> List[SecretDetection]:
        """Scan target path for secrets"""
        self.print_colored(f"\n🔍 Scanning for secrets in: {target_path}", "yellow")
        
        if os.path.isfile(target_path):
            detections = self.scanner.scan_file(target_path)
        else:
            detections = self.scanner.scan_directory(target_path, file_extensions)
        
        self.print_colored(f"✅ Scan completed. Found {len(detections)} potential secrets.", "green")
        return detections
    
    def display_findings(self, detections: List[SecretDetection]):
        """Display findings in a user-friendly format"""
        if not detections:
            self.print_colored("\n🎉 No secrets detected! Your codebase looks secure.", "bright_green")
            return
        
        self.print_colored(f"\n⚠️  SECURITY ALERT: {len(detections)} secrets detected!", "bright_red")
        
        # Group by file
        files_with_secrets = {}
        for detection in detections:
            if detection.file_path not in files_with_secrets:
                files_with_secrets[detection.file_path] = []
            files_with_secrets[detection.file_path].append(detection)
        
        for file_path, file_detections in files_with_secrets.items():
            self.print_colored(f"\n📄 File: {file_path}", "blue")
            
            for detection in file_detections:
                confidence_color = "red" if detection.confidence_score >= 0.8 else "yellow"
                self.print_colored(f"   ├─ Line {detection.line_number}: {detection.secret_type.value}", confidence_color)
                self.print_colored(f"   │  Confidence: {detection.confidence_score:.2f}", confidence_color)
                self.print_colored(f"   │  Variable: {detection.variable_name or 'N/A'}", "white")
                
                # Show masked secret
                masked_secret = self._mask_secret(detection.matched_text)
                self.print_colored(f"   │  Secret: {masked_secret}", "white")
                self.print_colored(f"   └─ Context: {detection.context.strip()}", "white")
    
    def _mask_secret(self, secret: str) -> str:
        """Mask secret for display"""
        if len(secret) <= 8:
            return "*" * len(secret)
        return f"{secret[:3]}{'*' * (len(secret) - 6)}{secret[-3:]}"
    
    def remediate_secrets(self, detections: List[SecretDetection], target_path: str) -> Dict:
        """Remediate detected secrets"""
        if not detections:
            self.print_colored("\n✅ No secrets to remediate.", "green")
            return {}
        
        self.print_colored(f"\n🔧 Starting remediation of {len(detections)} secrets...", "yellow")
        
        # Group detections by file
        files_to_remediate = {}
        for detection in detections:
            if detection.file_path not in files_to_remediate:
                files_to_remediate[detection.file_path] = []
            files_to_remediate[detection.file_path].append(detection)
        
        all_env_vars = {}
        remediated_files = []
        
        for file_path, file_detections in files_to_remediate.items():
            # Only remediate Python files for now
            if file_path.endswith('.py'):
                try:
                    self.print_colored(f"   🔄 Remediating {file_path}...", "white")
                    
                    # Add import os if needed
                    self.remediator.add_env_import(file_path)
                    
                    # Remediate the file
                    env_vars = self.remediator.remediate_file(file_path, file_detections)
                    all_env_vars.update(env_vars)
                    remediated_files.append(file_path)
                    
                except Exception as e:
                    self.print_colored(f"   ❌ Error remediating {file_path}: {str(e)}", "red")
        
        if all_env_vars:
            # Create environment files
            self.remediator.create_env_files(all_env_vars, target_path if os.path.isdir(target_path) else os.path.dirname(target_path))
            
            # Create/update .gitignore
            self.remediator.create_gitignore(target_path if os.path.isdir(target_path) else os.path.dirname(target_path))
        
        # Generate remediation report
        remediation_report = self.remediator.generate_remediation_report(
            detections, remediated_files, all_env_vars
        )
        
        self.print_colored(f"\n✅ Remediation completed!", "bright_green")
        self.print_colored(f"   📝 {len(remediated_files)} files modified", "green")
        self.print_colored(f"   🔑 {len(all_env_vars)} environment variables created", "green")
        
        return remediation_report
    
    def generate_security_report(self, detections: List[SecretDetection], output_file: str = None) -> Dict:
        """Generate comprehensive security report"""
        report = self.scanner.generate_report(detections)
        
        output_file = output_file or self.report_file
        
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            
            self.print_colored(f"\n📊 Security report saved to: {output_file}", "green")
            
        except Exception as e:
            self.print_colored(f"❌ Error saving report: {str(e)}", "red")
        
        return report
    
    def save_remediation_report(self, remediation_report: Dict, output_file: str = None):
        """Save remediation report"""
        output_file = output_file or self.remediation_report_file
        
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(remediation_report, f, indent=2, ensure_ascii=False)
            
            self.print_colored(f"📊 Remediation report saved to: {output_file}", "green")
            
        except Exception as e:
            self.print_colored(f"❌ Error saving remediation report: {str(e)}", "red")
    
    def print_summary(self, detections: List[SecretDetection], remediation_report: Dict = None):
        """Print execution summary"""
        self.print_colored("\n" + "="*60, "cyan")
        self.print_colored("📋 EXECUTION SUMMARY", "cyan")
        self.print_colored("="*60, "cyan")
        
        # Scan summary
        total_files = len(set(d.file_path for d in detections)) if detections else 0
        high_confidence = len([d for d in detections if d.confidence_score >= 0.8])
        
        self.print_colored(f"🔍 Files scanned: {total_files}", "white")
        self.print_colored(f"🚨 Secrets detected: {len(detections)}", "yellow" if detections else "green")
        self.print_colored(f"⚠️  High confidence: {high_confidence}", "red" if high_confidence else "green")
        
        if detections:
            secret_types = set(d.secret_type.value for d in detections)
            self.print_colored(f"🏷️  Secret types: {', '.join(secret_types)}", "white")
        
        # Remediation summary
        if remediation_report:
            summary = remediation_report.get("remediation_summary", {})
            self.print_colored(f"🔧 Files remediated: {summary.get('files_modified', 0)}", "green")
            self.print_colored(f"🔑 Environment variables: {summary.get('environment_variables_created', 0)}", "green")
        
        self.print_colored("\n📚 Next Steps:", "blue")
        if detections and remediation_report:
            self.print_colored("   1. Review .env file and add actual secret values", "white")
            self.print_colored("   2. Test your application with new environment variables", "white")
            self.print_colored("   3. Rotate any exposed secrets immediately", "white")
            self.print_colored("   4. Add secret scanning to your CI/CD pipeline", "white")
        elif detections:
            self.print_colored("   1. Run with --remediate to fix detected secrets", "white")
            self.print_colored("   2. Review the security report for details", "white")
        else:
            self.print_colored("   1. Integrate this scanner into your development workflow", "white")
            self.print_colored("   2. Set up automated scanning in CI/CD", "white")
        
        self.print_colored("="*60, "cyan")

def main():
    parser = argparse.ArgumentParser(
        description="Cybersecurity Secrets Scanner - Detect and remediate hardcoded secrets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --scan .                    # Scan current directory
  python main.py --scan . --remediate        # Scan and fix secrets
  python main.py --scan app.py --report      # Scan file and generate report
  python main.py --scan . --extensions .py .yaml  # Scan specific file types
        """
    )
    
    parser.add_argument(
        "--scan", 
        type=str, 
        required=True,
        help="Path to scan for secrets (file or directory)"
    )
    
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Automatically remediate detected secrets"
    )
    
    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate detailed security report"
    )
    
    parser.add_argument(
        "--extensions",
        nargs="+",
        default=[".py", ".yaml", ".yml", ".json", ".env", ".conf"],
        help="File extensions to scan (default: .py .yaml .yml .json .env .conf)"
    )
    
    parser.add_argument(
        "--output",
        type=str,
        help="Output file for security report (default: output.json)"
    )
    
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress banner display"
    )
    
    args = parser.parse_args()
    
    # Initialize scanner
    scanner_app = SecurityScanner()
    
    if not args.no_banner:
        scanner_app.print_banner()
    
    # Validate target path
    if not os.path.exists(args.scan):
        scanner_app.print_colored(f"❌ Error: Path '{args.scan}' does not exist.", "red")
        sys.exit(1)
    
    try:
        # Step 1: Scan for secrets
        detections = scanner_app.scan_for_secrets(args.scan, args.extensions)
        
        # Step 2: Display findings
        scanner_app.display_findings(detections)
        
        # Step 3: Generate security report if requested
        if args.report or detections:
            security_report = scanner_app.generate_security_report(detections, args.output)
        
        # Step 4: Remediate if requested
        remediation_report = None
        if args.remediate and detections:
            remediation_report = scanner_app.remediate_secrets(detections, args.scan)
            if remediation_report:
                scanner_app.save_remediation_report(remediation_report)
        
        # Step 5: Print summary
        scanner_app.print_summary(detections, remediation_report)
        
        # Exit with appropriate code
        if detections and not args.remediate:
            scanner_app.print_colored("\n⚠️  Secrets detected! Run with --remediate to fix them.", "yellow")
            sys.exit(1)  # Non-zero exit for CI/CD integration
        else:
            sys.exit(0)
            
    except KeyboardInterrupt:
        scanner_app.print_colored("\n\n❌ Scan interrupted by user.", "red")
        sys.exit(1)
    except Exception as e:
        scanner_app.print_colored(f"\n❌ Unexpected error: {str(e)}", "red")
        sys.exit(1)

if __name__ == "__main__":
    main()