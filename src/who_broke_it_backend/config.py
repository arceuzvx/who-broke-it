from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    # Database
    database_url: str

    # Application
    app_name: str = "Who Broke It Backend"
    debug: bool = False

    # Adaption Labs Inference Provider
    adaption_api_key: str = ""
    adaption_base_url: str = "https://api.prod.adaptionlabs.ai/api/v1"
    # Per-role model configuration
    adaption_model_default: str = "qwen3.5-397b"
    adaption_model_behavioural: str = "qwen3.5-397b"
    adaption_model_forensic: str = "qwen3.5-397b"
    adaption_model_attack_path: str = "qwen3.5-397b"
    adaption_model_skeptic: str = "qwen3.5-397b"
    adaption_model_test: str = "qwen3.5-397b"
    adaption_model_schema_mapper: str = "qwen3.5-397b"
    adaption_model_chat: str = "qwen3.5-397b"

    # Job processing
    job_poll_interval_seconds: int = 5
    job_timeout_seconds: int = 300
    job_stale_seconds: int = 120

    # Demo mode
    demo_mode: bool = False
    demo_replay: bool = False

    # Rate limiting
    rate_limit_per_ip: int = 10
    rate_limit_window_seconds: int = 60

    # Upload caps
    max_upload_size_mb: int = 50
    max_upload_files: int = 20

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def adaption_model_for(self, role: str) -> str:
        """Get the model name for a specific agent role.

        Args:
            role: Agent role name (e.g., 'behavioural', 'forensic', 'test')

        Returns:
            Model name from env vars, falling back to default
        """
        attr_name = f"adaption_model_{role.lower()}"
        return getattr(self, attr_name, self.adaption_model_default)


settings = Settings()
