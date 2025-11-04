"""
Secrets Remediation System
Automatically fixes detected secrets by replacing them with secure alternatives
"""

import os
import re
import shutil
from typing import List, Dict, Tuple
from secrets_scanner import SecretDetection, SecretType

class SecretsRemediator:
    def __init__(self):
        self.backup_suffix = ".backup"
        self.env_template = ".env.template"
        self.env_file = ".env"
    
    def remediate_file(self, file_path: str, detections: List[SecretDetection]) -> Dict[str, str]:
        """
        Remediate secrets in a file by replacing them with environment variables
        Returns a dictionary of environment variables to set
        """
        env_vars = {}
        
        # Create backup
        backup_path = file_path + self.backup_suffix
        shutil.copy2(file_path, backup_path)
        
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                content = file.read()
            
            original_content = content
            lines = content.split('\n')
            
            # Group detections by line number for efficient processing
            detections_by_line = {}
            for detection in detections:
                if detection.file_path == file_path:
                    line_num = detection.line_number - 1  # Convert to 0-based
                    if line_num not in detections_by_line:
                        detections_by_line[line_num] = []
                    detections_by_line[line_num].append(detection)
            
            # Process each line with detections
            for line_num in sorted(detections_by_line.keys(), reverse=True):
                line_detections = detections_by_line[line_num]
                original_line = lines[line_num]
                new_line = original_line
                
                for detection in line_detections:
                    env_var_name, replacement, env_value = self._generate_replacement(detection)
                    
                    # Replace the secret with environment variable reference
                    new_line = new_line.replace(
                        f"'{detection.matched_text}'", 
                        replacement
                    ).replace(
                        f'"{detection.matched_text}"', 
                        replacement
                    )
                    
                    env_vars[env_var_name] = env_value
                
                lines[line_num] = new_line
            
            # Write the remediated content
            remediated_content = '\n'.join(lines)
            with open(file_path, 'w', encoding='utf-8') as file:
                file.write(remediated_content)
            
            print(f"✅ Remediated {len(detections)} secrets in {file_path}")
            
        except Exception as e:
            # Restore from backup if something goes wrong
            shutil.copy2(backup_path, file_path)
            print(f"❌ Error remediating {file_path}: {str(e)}")
            raise
        
        return env_vars
    
    def _generate_replacement(self, detection: SecretDetection) -> Tuple[str, str, str]:
        """
        Generate environment variable name, replacement code, and example value
        """
        base_name = detection.variable_name.upper() if detection.variable_name else "SECRET"
        
        # Generate environment variable name based on secret type
        if detection.secret_type == SecretType.API_KEY:
            env_var_name = f"{base_name}_API_KEY"
            replacement = f"os.environ.get('{env_var_name}')"
        elif detection.secret_type == SecretType.PASSWORD:
            env_var_name = f"{base_name}_PASSWORD"
            replacement = f"os.environ.get('{env_var_name}')"
        elif detection.secret_type == SecretType.AWS_ACCESS_KEY:
            env_var_name = "AWS_ACCESS_KEY_ID"
            replacement = f"os.environ.get('{env_var_name}')"
        elif detection.secret_type == SecretType.AWS_SECRET_KEY:
            env_var_name = "AWS_SECRET_ACCESS_KEY"
            replacement = f"os.environ.get('{env_var_name}')"
        else:
            env_var_name = f"{base_name}_SECRET"
            replacement = f"os.environ.get('{env_var_name}')"
        
        # Generate masked example value
        example_value = self._mask_secret(detection.matched_text)
        
        return env_var_name, replacement, example_value
    
    def _mask_secret(self, secret: str) -> str:
        """
        Create a masked version of the secret for .env.template
        """
        if len(secret) <= 4:
            return "<REDACTED>"
        
        # Show first 2 and last 2 characters, mask the rest
        return f"{secret[:2]}{'*' * (len(secret) - 4)}{secret[-2:]}"
    
    def create_env_files(self, env_vars: Dict[str, str], project_dir: str):
        """
        Create .env.template and .env files with the detected environment variables
        """
        env_template_path = os.path.join(project_dir, self.env_template)
        env_file_path = os.path.join(project_dir, self.env_file)
        
        # Create .env.template with masked values
        with open(env_template_path, 'w') as f:
            f.write("# Environment Variables Template\n")
            f.write("# Copy this file to .env and replace masked values with actual secrets\n\n")
            for var_name, masked_value in env_vars.items():
                f.write(f"{var_name}={masked_value}\n")
        
        # Create .env with placeholder values if it doesn't exist
        if not os.path.exists(env_file_path):
            with open(env_file_path, 'w') as f:
                f.write("# Environment Variables\n")
                f.write("# Replace these placeholder values with your actual secrets\n\n")
                for var_name, masked_value in env_vars.items():
                    placeholder = self._generate_placeholder(var_name)
                    f.write(f"{var_name}={placeholder}\n")
        
        print(f"✅ Created {self.env_template}")
        print(f"✅ Created {self.env_file}")
    
    def _generate_placeholder(self, var_name: str) -> str:
        """Generate appropriate placeholder values for different types of secrets"""
        if "API_KEY" in var_name:
            return "your_api_key_here"
        elif "PASSWORD" in var_name:
            return "your_secure_password"
        elif "AWS_ACCESS_KEY_ID" in var_name:
            return "AKIAIOSFODNN7EXAMPLE"
        elif "AWS_SECRET_ACCESS_KEY" in var_name:
            return "your_aws_secret_access_key"
        else:
            return "your_secret_value"
    
    def create_gitignore(self, project_dir: str):
        """
        Create or update .gitignore to exclude sensitive files
        """
        gitignore_path = os.path.join(project_dir, ".gitignore")
        
        # Entries to add to .gitignore
        sensitive_patterns = [
            "# Environment variables",
            ".env",
            "*.backup",
            "",
            "# Secret files",
            "secrets/",
            "*.key",
            "*.pem",
            "",
            "# Python",
            "__pycache__/",
            "*.pyc",
            "*.pyo",
            "*.pyd",
            ".Python",
            "venv/",
            "env/",
            ""
        ]
        
        existing_content = ""
        if os.path.exists(gitignore_path):
            with open(gitignore_path, 'r') as f:
                existing_content = f.read()
        
        # Only add patterns that don't already exist
        new_patterns = []
        for pattern in sensitive_patterns:
            if pattern and pattern not in existing_content:
                new_patterns.append(pattern)
        
        if new_patterns:
            with open(gitignore_path, 'a') as f:
                if existing_content and not existing_content.endswith('\n'):
                    f.write('\n')
                f.write('\n'.join(new_patterns))
                f.write('\n')
            
            print(f"✅ Updated .gitignore with {len([p for p in new_patterns if p])} new patterns")
    
    def add_env_import(self, file_path: str):
        """
        Add import os statement to Python files if not already present
        """
        if not file_path.endswith('.py'):
            return
        
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Check if 'import os' is already present
        if re.search(r'^import\s+os\b', content, re.MULTILINE):
            return
        
        # Add import os at the top of the file
        lines = content.split('\n')
        
        # Find the right place to insert the import
        insert_index = 0
        for i, line in enumerate(lines):
            if line.strip().startswith('#') or line.strip() == '':
                continue
            elif line.strip().startswith('import ') or line.strip().startswith('from '):
                insert_index = i + 1
            else:
                break
        
        lines.insert(insert_index, 'import os')
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        
        print(f"✅ Added 'import os' to {file_path}")
    
    def generate_remediation_report(self, original_detections: List[SecretDetection], 
                                  remediated_files: List[str], 
                                  env_vars: Dict[str, str]) -> Dict:
        """
        Generate a report of the remediation process
        """
        return {
            "remediation_summary": {
                "total_secrets_remediated": len(original_detections),
                "files_modified": len(remediated_files),
                "environment_variables_created": len(env_vars),
                "remediation_timestamp": __import__('datetime').datetime.now().isoformat()
            },
            "modified_files": remediated_files,
            "environment_variables": list(env_vars.keys()),
            "next_steps": [
                "Update .env file with actual secret values",
                "Verify all applications load environment variables correctly",
                "Test the application to ensure it works with new configuration",
                "Rotate any exposed secrets that were hardcoded",
                "Add secret scanning to your CI/CD pipeline",
                "Review and update access controls for secret management"
            ]
        }