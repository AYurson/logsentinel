"""应用配置。

所有配置项通过环境变量（前缀 ``LOGSENTINEL_``）或 ``backend/.env`` 注入，
例如 ``LOGSENTINEL_DATABASE_URL`` / ``LOGSENTINEL_LLM_API_KEY``。
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """LogSentinel 运行期配置（默认值即离线零运维演示配置）。"""

    model_config = SettingsConfigDict(
        env_prefix="LOGSENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "LogSentinel"
    database_url: str = "sqlite:///./logsentinel.db"
    rules_dir: str = "./rules"
    datasets_dir: str = "../datasets/scenarios"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout: int = 15

    @property
    def llm_enabled(self) -> bool:
        """是否配置了可用的 LLM 凭据（否则研判降级为本地模板）。"""
        return bool(self.llm_api_key.strip())


def get_settings() -> Settings:
    """返回当前环境变量 / .env 解析出的配置对象。

    刻意不做进程级缓存：每次调用都重新读取环境变量，便于测试用 monkeypatch
    覆盖 ``LOGSENTINEL_*`` 后立即生效。构造 Settings 的开销可忽略。
    """
    return Settings()


__all__ = ["Settings", "get_settings"]
