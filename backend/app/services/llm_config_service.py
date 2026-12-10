"""运行期自定义 LLM 配置服务。

把 OpenAI 兼容端点（``base_url`` / ``api_key`` / ``model`` / ``timeout``）持久化到
``system_settings`` 表（``key="llm_config"``，值为 JSON 字符串），让前端无需改环境
变量即可接入本地 Ollama 或任意兼容网关。环境变量仍是默认值来源：

* :func:`get_effective_llm_settings` —— 环境变量默认值 + 运行期行覆盖后的 ``Settings``；
* :func:`get_llm_config_view` —— 前端视图（凭据只出掩码，永不出明文）；
* :func:`save_llm_config` —— 校验后 upsert（``clear_api_key`` 可显式清空凭据）；
* :func:`test_llm_connection` —— 最小 ``/chat/completions`` 连通性探测。

安全约定：``api_key`` 只写不读——任何视图、日志、错误消息都不得包含明文凭据。
"""

from __future__ import annotations

import json
import math
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings, is_local_llm_host
from app.domain.models import utcnow
from app.repositories.orm_models import SystemSettingORM

#: ``system_settings`` 中承载 LLM 配置的行主键。
LLM_CONFIG_KEY = "llm_config"

#: 超时默认值与允许区间（秒）。
DEFAULT_TIMEOUT_SECONDS = 90.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 300.0
#: 连接建立超时上限（秒）：与读取超时解耦，避免不可达主机卡满整个 read timeout。
DEFAULT_CONNECT_TIMEOUT_SECONDS = 15.0


# ------------------------------------------------------------------ 纯函数工具


def mask_api_key(api_key: str) -> str:
    """把凭据压成可展示的掩码（空字符串保持为空，绝不回传原文）。"""
    text = (api_key or "").strip()
    if not text:
        return ""
    if len(text) <= 4:
        return "****"
    if len(text) <= 8:
        return "***" + text[-2:]
    return f"{text[:4]}...{text[-4:]}"


def is_local_llm_url(base_url: str) -> bool:
    """是否指向本地免鉴权 LLM 端点（``localhost`` / 回环 / 通配地址）。"""
    return is_local_llm_host(base_url)


def _coerce_float(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _validate_base_url(base_url: str) -> str:
    text = (base_url or "").strip()
    if text:
        if not text.lower().startswith(("http://", "https://")):
            raise ValueError("base_url 必须以 http:// 或 https:// 开头")
        try:
            parsed = urlparse(text)
        except ValueError as exc:
            raise ValueError("base_url 格式非法") from exc
        if not parsed.hostname:
            raise ValueError("base_url 缺少有效主机名")
    return text


def build_chat_completions_url(base_url: str) -> str:
    """规范化 ``base_url`` 并拼接 ``/chat/completions``（避免用户误填完整路径时重复拼接）。"""
    clean = (base_url or "").strip().rstrip("/")
    if clean.lower().endswith("/chat/completions"):
        return clean
    return f"{clean}/chat/completions"


def build_llm_httpx_timeout(timeout_seconds: float) -> httpx.Timeout:
    """构造连接/读取解耦的 ``httpx.Timeout``。

    * ``connect`` / ``pool`` 上限为 15s，快速暴露网络不可达或代理故障；
    * ``read`` 遵循用户配置（默认 90s，流式模式下作用于相邻分片间隔），避免长报告或推理模型超时。
    """
    read_timeout = max(MIN_TIMEOUT_SECONDS, float(timeout_seconds))
    connect_timeout = min(DEFAULT_CONNECT_TIMEOUT_SECONDS, read_timeout)
    write_timeout = min(30.0, max(15.0, read_timeout))
    pool_timeout = min(DEFAULT_CONNECT_TIMEOUT_SECONDS, read_timeout)
    return httpx.Timeout(
        connect=connect_timeout,
        read=read_timeout,
        write=write_timeout,
        pool=pool_timeout,
    )


def extract_error_detail(response: Any, *, max_len: int = 200) -> str:
    """从非 200 响应中提取简短可读的上游错误摘要（兼容极简测试替身）。"""
    try:
        body = response.json()
    except Exception:  # noqa: BLE001 - 非 JSON 或替身未实现
        body = None
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("code") or err.get("type")
            if isinstance(msg, str) and msg.strip():
                return msg.strip()[:max_len]
        elif isinstance(err, str) and err.strip():
            return err.strip()[:max_len]
        for key in ("detail", "message"):
            val = body.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:max_len]
    try:
        text = getattr(response, "text", None)
    except Exception:  # noqa: BLE001 - 未读取的流式响应或替身
        text = None
    if isinstance(text, str) and text.strip():
        compact = " ".join(text.strip().split())
        return compact[:max_len]
    return ""


def _validate_timeout(value: object) -> float:
    seconds = _coerce_float(value)
    if seconds is None:
        raise ValueError("timeout 必须为数字")
    if not (MIN_TIMEOUT_SECONDS <= seconds <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"timeout 必须在 {MIN_TIMEOUT_SECONDS:.0f}~{MAX_TIMEOUT_SECONDS:.0f} 秒之间"
        )
    return seconds


def redact_secret(message: str, secret: str) -> str:
    """兜底脱敏：外部异常文本里若回显了凭据，替换为 ``***``。"""
    text = str(message)
    clean_secret = (secret or "").strip()
    if clean_secret and clean_secret in text:
        text = text.replace(clean_secret, "***")
    return text


_redact = redact_secret


# ------------------------------------------------------------------ 持久化读写


def _read_runtime_config(session: Session) -> dict[str, object] | None:
    """读取 ``system_settings(key="llm_config")``；无行或非法 JSON 返回 ``None``。"""
    row = session.get(SystemSettingORM, LLM_CONFIG_KEY)
    if row is None:
        return None
    try:
        payload = json.loads(row.value_json or "{}")
    except (TypeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _write_runtime_config(session: Session, payload: dict[str, object]) -> None:
    """upsert 运行期配置行（``updated_at`` 为 UTC ISO-8601 字符串）。"""
    value_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    updated_at = utcnow().isoformat()
    row = session.get(SystemSettingORM, LLM_CONFIG_KEY)
    if row is None:
        session.add(
            SystemSettingORM(
                key=LLM_CONFIG_KEY, value_json=value_json, updated_at=updated_at
            )
        )
    else:
        row.value_json = value_json
        row.updated_at = updated_at


# ------------------------------------------------------------------ 对外接口


def get_effective_llm_settings(session: Session) -> Settings:
    """环境变量默认值 + 运行期行覆盖后的生效配置。

    运行期行里显式存下的空 ``api_key`` 同样生效——用户清空凭据后必须立刻回到
    离线模板通道，即使环境变量里还留着旧 Key。
    """
    base = get_settings()
    runtime = _read_runtime_config(session)
    if runtime is None:
        return base

    overrides: dict[str, object] = {}
    if "base_url" in runtime:
        overrides["llm_base_url"] = str(runtime.get("base_url") or "")
    if "api_key" in runtime:
        overrides["llm_api_key"] = str(runtime.get("api_key") or "")
    if "model" in runtime:
        overrides["llm_model"] = str(runtime.get("model") or "")
    runtime_timeout = _coerce_float(runtime.get("timeout"))
    if runtime_timeout is not None:
        overrides["llm_timeout_seconds"] = runtime_timeout
    return base.model_copy(update=overrides) if overrides else base


def get_llm_config_view(session: Session) -> dict[str, object]:
    """前端可安全展示的配置视图（``api_key`` 仅以掩码出现）。"""
    runtime = _read_runtime_config(session)
    effective = get_effective_llm_settings(session)
    status = "connected" if effective.llm_enabled else "unconfigured"
    if status == "unconfigured":
        source = "unconfigured"
    elif runtime is not None:
        source = "runtime"
    else:
        source = "env"
    return {
        "base_url": effective.llm_base_url,
        "model": effective.llm_model,
        "timeout": float(effective.effective_llm_timeout),
        "has_api_key": bool(effective.llm_api_key.strip()),
        "api_key_masked": mask_api_key(effective.llm_api_key),
        "source": source,
        "status": status,
    }


def save_llm_config(
    session: Session,
    *,
    base_url: str,
    model: str,
    timeout: float | None = None,
    api_key: str | None = None,
    clear_api_key: bool = False,
) -> dict[str, object]:
    """校验并持久化运行期 LLM 配置，返回最新视图。

    Raises:
        ValueError: ``base_url`` 协议非法或 ``timeout`` 越界。
    """
    clean_base_url = _validate_base_url(base_url)
    clean_model = (model or "").strip()
    existing_runtime = _read_runtime_config(session)
    if timeout is not None:
        clean_timeout = _validate_timeout(timeout)
    else:
        saved_timeout = (
            _coerce_float(existing_runtime.get("timeout"))
            if existing_runtime is not None
            else None
        )
        if (
            saved_timeout is not None
            and MIN_TIMEOUT_SECONDS <= saved_timeout <= MAX_TIMEOUT_SECONDS
        ):
            clean_timeout = saved_timeout
        else:
            clean_timeout = DEFAULT_TIMEOUT_SECONDS

    if clear_api_key:
        effective_key = ""
    elif api_key is not None and api_key.strip():
        effective_key = api_key.strip()
    else:
        if existing_runtime is not None and "api_key" in existing_runtime:
            effective_key = str(existing_runtime.get("api_key") or "")
        else:
            effective_key = get_settings().llm_api_key

    _write_runtime_config(
        session,
        {
            "base_url": clean_base_url,
            "api_key": effective_key,
            "model": clean_model,
            "timeout": clean_timeout,
        },
    )
    session.commit()
    return get_llm_config_view(session)


def test_llm_connection(
    session: Session,
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    timeout: float | None = None,
) -> dict[str, object]:
    """对合并后的配置做一次最小 ``/chat/completions`` 探测。

    非空入参覆盖当前生效配置；返回体只含状态、耗时与脱敏后的消息。

    Raises:
        ValueError: ``base_url`` 协议非法、``model`` 为空或 ``timeout`` 越界。
    """
    effective = get_effective_llm_settings(session)

    eff_base_url = _validate_base_url((base_url or "").strip() or effective.llm_base_url)
    eff_model = (model or "").strip() or effective.llm_model.strip()
    eff_key = (api_key or "").strip() or effective.llm_api_key.strip()
    eff_timeout = (
        _validate_timeout(timeout) if timeout is not None else effective.effective_llm_timeout
    )
    if not eff_model:
        raise ValueError("model 不能为空")

    if not eff_key and not is_local_llm_url(eff_base_url):
        return {
            "ok": False,
            "latency_ms": 0,
            "model": eff_model,
            "base_url": eff_base_url,
            "message": "请先填写 API Key（本地 Ollama 除外）",
        }

    url = build_chat_completions_url(eff_base_url)
    headers = {"Content-Type": "application/json"}
    if eff_key:
        headers["Authorization"] = f"Bearer {eff_key}"
    payload = {
        "model": eff_model,
        "messages": [{"role": "user", "content": "ping"}],
        "max_tokens": 8,
        "temperature": 0,
    }
    httpx_timeout = build_llm_httpx_timeout(eff_timeout)
    trust_env = not is_local_llm_url(eff_base_url)

    started = time.perf_counter()
    try:
        with httpx.Client(
            timeout=httpx_timeout,
            follow_redirects=True,
            trust_env=trust_env,
        ) as client:
            response = client.post(url, json=payload, headers=headers)
    except httpx.ConnectTimeout as exc:
        return _failure(
            eff_base_url,
            eff_model,
            eff_key,
            started,
            f"连接超时（connect timeout={httpx_timeout.connect:g}s），请检查 API Base URL、网络连通性或代理设置：{exc}",
        )
    except httpx.ReadTimeout as exc:
        return _failure(
            eff_base_url,
            eff_model,
            eff_key,
            started,
            f"模型响应超时（read timeout={eff_timeout:g}s），请调大超时时间或检查端点状态：{exc}",
        )
    except httpx.TimeoutException as exc:
        return _failure(
            eff_base_url,
            eff_model,
            eff_key,
            started,
            f"请求超时（timeout={eff_timeout:g}s），请调大超时时间后重试：{exc}",
        )
    except httpx.HTTPError as exc:
        return _failure(
            eff_base_url, eff_model, eff_key, started, f"网络异常：{type(exc).__name__}: {exc}"
        )
    except (ValueError, ImportError) as exc:  # 客户端侧构造失败（非法 URL / 头字段 / SOCKS 代理依赖等）
        return _failure(eff_base_url, eff_model, eff_key, started, f"请求构造失败：{exc}")

    latency_ms = int((time.perf_counter() - started) * 1000)
    if response.status_code != 200:
        detail = extract_error_detail(response)
        suffix = f"：{detail}" if detail else ""
        return _failure(
            eff_base_url,
            eff_model,
            eff_key,
            started,
            f"接口返回非 200（HTTP {response.status_code}）{suffix}",
        )
    try:
        body = response.json()
    except ValueError:
        return _failure(eff_base_url, eff_model, eff_key, started, "响应不是合法 JSON")
    if not isinstance(body, dict) or not ({"choices", "id", "object"} & set(body)):
        return _failure(
            eff_base_url, eff_model, eff_key, started, "响应结构不符合 chat/completions 契约"
        )
    return {
        "ok": True,
        "latency_ms": latency_ms,
        "model": eff_model,
        "base_url": eff_base_url,
        "message": f"连接成功，模型 {eff_model} 响应正常",
    }


def _failure(
    base_url: str,
    model: str,
    api_key: str,
    started: float,
    message: str,
) -> dict[str, object]:
    """构造失败结果（耗时实测，消息脱敏）。"""
    return {
        "ok": False,
        "latency_ms": int((time.perf_counter() - started) * 1000),
        "model": model,
        "base_url": base_url,
        "message": _redact(message, api_key),
    }


__all__ = [
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "LLM_CONFIG_KEY",
    "MAX_TIMEOUT_SECONDS",
    "MIN_TIMEOUT_SECONDS",
    "build_chat_completions_url",
    "build_llm_httpx_timeout",
    "extract_error_detail",
    "get_effective_llm_settings",
    "get_llm_config_view",
    "is_local_llm_url",
    "mask_api_key",
    "redact_secret",
    "save_llm_config",
    "test_llm_connection",
]
