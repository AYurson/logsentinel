"""LogSentinel MCP Stdio 传输入口（``python -m app.mcp.stdio`` / ``logsentinel-mcp``）。

严格遵守 Stdio MCP 规范：仅向 ``stdout`` 输出合法的逐行 JSON-RPC 2.0 响应；
任何启动或异常诊断均写入 ``stderr``。
"""

from __future__ import annotations

import json
import sys

from app.core.database import get_session_factory, init_db
from app.main import sync_rules_to_db
from app.mcp.server import LogSentinelMcpServer


def _write_line(payload: object) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    try:
        init_db()
        sync_rules_to_db()
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[logsentinel-mcp] startup warning: {exc}\n")
        sys.stderr.flush()

    server = LogSentinelMcpServer()
    session_factory = get_session_factory()

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            _write_line(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )
            continue

        session = session_factory()
        try:
            response = server.handle_payload(payload, session)
        except Exception as exc:  # noqa: BLE001
            session.rollback()
            req_id = payload.get("id") if isinstance(payload, dict) else None
            response = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal error: {exc}"},
            }
        finally:
            session.close()

        if response is not None:
            _write_line(response)


if __name__ == "__main__":
    main()
