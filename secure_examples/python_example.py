#!/usr/bin/env python3
"""
Secure Configuration Example
Shows how to properly handle secrets using environment variables
"""

import os
from typing import Optional


class SecureConfig:
    """Secure configuration class using environment variables"""
    
    def __init__(self):
        self.api_key = self._get_required_env('API_KEY')
        self.db_password = self._get_required_env('DB_PASSWORD')
        self.aws_access_key_id = self._get_required_env('AWS_ACCESS_KEY_ID')
        self.aws_secret_access_key = self._get_required_env('AWS_SECRET_ACCESS_KEY')
        
    def _get_required_env(self, key: str) -> str:
        """Get required environment variable or raise error"""
        value = os.getenv(key)
        if value is None:
            raise ValueError(f"Required environment variable {key} is not set")
        return value
        
    def _get_optional_env(self, key: str, default: str = None) -> Optional[str]:
        """Get optional environment variable with default"""
        return os.getenv(key, default)


# Example usage
if __name__ == "__main__":
    try:
        config = SecureConfig()
        print("Configuration loaded successfully!")
        print(f"API Key present: {'Yes' if config.api_key else 'No'}")
        print(f"DB Password present: {'Yes' if config.db_password else 'No'}")
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Please ensure all required environment variables are set.")
