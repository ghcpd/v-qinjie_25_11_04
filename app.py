"""Application entry point.

This module no longer stores secrets in plaintext. Instead, it expects
consumers to provide sensitive values through environment variables or a
dedicated secret manager. Placeholder strings make any accidental leakage
obvious while keeping the source tree free of real credentials.
"""

import os
from dataclasses import dataclass


@dataclass
class Settings:
	api_key: str
	db_password: str


def load_settings() -> Settings:
	"""Load settings from environment variables, masking when unavailable."""

	missing = []
	api_key = os.environ.get("APP_API_KEY")
	if not api_key:
		missing.append("APP_API_KEY")
		api_key = "<REDACTED>"

	db_password = os.environ.get("APP_DB_PASSWORD")
	if not db_password:
		missing.append("APP_DB_PASSWORD")
		db_password = "<REDACTED>"

	if missing:
		print(
			"Warning: Secrets missing for %s; using masked placeholders instead." % ", ".join(missing)
		)

	return Settings(api_key=api_key, db_password=db_password)


def main() -> None:
	settings = load_settings()
	print("Server started with masked configuration.")
	print(f"API key configured: {settings.api_key != '<REDACTED>'}")
	print(f"Database password configured: {settings.db_password != '<REDACTED>'}")


if __name__ == "__main__":
	main()