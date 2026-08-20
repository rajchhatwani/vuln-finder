from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    DATABASE_URL: str
    REDIS_URL: str = "redis://localhost:6379/0"
    TASK_TIME_LIMIT: int = 300
    TASK_SOFT_TIME_LIMIT: int = 240
    CHECK_TIMEOUT_SECONDS: int = 15
    NVD_API_KEY: str | None = None
    OPENAI_API_KEY: str
    
    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )

settings = Settings()