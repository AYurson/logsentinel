"""应用配置。

所有配置项通过环境变量（前缀 ``LOGSENTINEL_``）或 ``backend/.env`` 注入，
例如 ``LOGSENTINEL_DATABASE_URL`` / ``LOGSENTINEL_LLM_API_KEY``。

环境变量只是默认值来源：前端可在运行期覆盖 LLM 端点（见
:mod:`app.services.llm_config_service`），覆盖结果落在 ``system_settings`` 表中。
"""

from __future__ import annotations

from urllib.parse import urlparse

from pydantic_settings import BaseSettings, SettingsConfigDict

#: 视为「本地部署、免 API Key」的 LLM 主机名（如本地 Ollama）。
LOCAL_LLM_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def is_local_llm_host(url: str) -> bool:
    """``url`` 的主机名是否属于免鉴权的本地端点（``localhost`` / 回环 / 通配地址）。"""
    text = (url or "").strip()
    if not text:
        return False
    try:
        hostname = urlparse(text).hostname
    except ValueError:  # 非法 IPv6 / 端口溢出等
        return False
    return bool(hostname) and hostname.lower() in LOCAL_LLM_HOSTS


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
    llm_timeout: int = 90
    llm_timeout_seconds: float | None = None
    """运行期覆盖的 LLM 超时（秒）；``None`` 表示沿用 ``llm_timeout``。"""
    mcp_enabled: bool = True
    mcp_auth_token: str = ""

    @property
    def effective_llm_timeout(self) -> float:
        """httpx 实际使用的超时秒数：运行期覆盖优先，否则回落 ``llm_timeout``。"""
        if self.llm_timeout_seconds is not None:
            return float(self.llm_timeout_seconds)
        return float(self.llm_timeout)

    @property
    def llm_enabled(self) -> bool:
        """是否存在可用的 LLM 通道（否则研判降级为本地模板）。

        需同时配置 ``base_url``、``model`` 与非空 ``api_key``（本地 Ollama 可填
        ``ollama`` 占位密钥，清空密钥即可显式切回离线模板）。
        """
        return bool(
            self.llm_api_key.strip()
            and self.llm_base_url.strip()
            and self.llm_model.strip()
        )


def get_settings() -> Settings:
    """返回当前环境变量 / .env 解析出的配置对象。

    刻意不做进程级缓存：每次调用都重新读取环境变量，便于测试用 monkeypatch
    覆盖 ``LOGSENTINEL_*`` 后立即生效。构造 Settings 的开销可忽略。
    """
    return Settings()


__all__ = ["LOCAL_LLM_HOSTS", "Settings", "get_settings", "is_local_llm_host"]
