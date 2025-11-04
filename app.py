"""Application entry point that retrieves sensitive settings from environment variables.
Avoid storing secrets in source; rely on injected environment variables or secret managers instead.
"""

import os
from dataclasses import dataclass


@dataclass
class AppConfig:
    api_key: str
    db_password: str


def _require_env(var_name: str) -> str:
    """Fetch a required environment variable or raise to prevent silent secret exposure."""
    value = os.getenv(var_name)
    if not value:
        raise RuntimeError(f"Environment variable {var_name} must be set before starting the application.")
    return value


def load_config() -> AppConfig:
    """Load sensitive configuration values from environment variables."""
    return AppConfig(
        api_key=_require_env("APP_API_KEY"),
        db_password=_require_env("DB_PASSWORD"),
    )


def main() -> None:
    config = load_config()
    # Business logic would use the secrets here without ever logging or returning them.
    print("Server started...")


if __name__ == "__main__":
    main()
