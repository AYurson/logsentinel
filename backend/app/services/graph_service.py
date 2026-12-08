"""主体-资源关系图谱服务：把一条 Incident 的证据链还原成有向图。

图谱语义
--------
以 Incident 下全部 Alert 的证据事件（``AlertRepository.get_evidence_events``）为原料，
抽取 5 类实体并连边：

* ``ip``      —— 攻击源 IP（``event.source_ip``）
* ``user``    —— 系统账号（``event.actor_user``）
* ``process`` —— 执行进程（``event.actor_process``）
* ``file``    —— 敏感文件（``resource_type == file`` 的 ``resource_target``）
* ``device``  —— 隐私设备（``resource_type == device`` 的 ``resource_target``）

节点按 ``(category, name)`` 去重合并：``value`` = 关联事件数，``event_ids`` = 去重事件 ID。
``risk_domain`` 按 ``privacy > security > neutral`` 优先级合并（隐私侵犯优先暴露）。

有向边（``source → target``）语义与标签：

* ``ip → user``     ：``SSH 爆破``（auth_failed） / ``SSH 登录``（auth_success）
* ``user → process``：``sudo 提权``（privilege_escalation） / ``启动进程``（process_exec）
* ``process → file/device``：``越权读取``（file_read） / ``越权写入``（file_write） /
  ``设备访问``（device_access） / ``权限调用``（permission_use）

返回载荷严格对齐 ``frontend/src/types/api.ts`` 的 ``IncidentGraph``
（``incident_id`` / ``nodes`` / ``links`` / ``categories``）。
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.repositories.alert_repo import AlertRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.orm_models import AlertORM, NormalizedEventORM

#: 图谱分类固定顺序（与前端 ``GraphNodeCategory`` 一致）。
GRAPH_CATEGORIES: list[dict[str, str]] = [
    {"name": "ip", "label": "攻击源 IP"},
    {"name": "user", "label": "系统账号"},
    {"name": "process", "label": "执行进程"},
    {"name": "file", "label": "敏感文件"},
    {"name": "device", "label": "隐私设备"},
]

#: 风险域合并优先级：数值越大优先级越高。
_RISK_PRIORITY: dict[str, int] = {"neutral": 0, "security": 1, "privacy": 2}


def _merge_risk(current: str, incoming: str | None) -> str:
    """按 ``privacy > security > neutral`` 合并两个风险域。"""
    if not incoming:
        return current
    if _RISK_PRIORITY.get(incoming, 0) > _RISK_PRIORITY.get(current, 0):
        return incoming
    return current


def _ip_user_label(action: str) -> str:
    if action == "auth_failed":
        return "SSH 爆破"
    if action == "auth_success":
        return "SSH 登录"
    return "网络访问"


def _user_process_label(action: str) -> str:
    if action == "privilege_escalation":
        return "sudo 提权"
    return "启动进程"


def _resource_label(action: str) -> str:
    return {
        "file_read": "越权读取",
        "file_write": "越权写入",
        "device_access": "设备访问",
        "permission_use": "权限调用",
    }.get(action, "资源访问")


class IncidentGraphService:
    """基于一条 Incident 的证据事件构建主体-资源有向图。"""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._alert_repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)

    def build_graph(self, incident_id: str) -> dict[str, Any]:
        """构建并返回 ``IncidentGraph`` 字典。

        Raises:
            LookupError: 攻击链不存在。
        """
        incident = self._incident_repo.get(incident_id)
        if incident is None:
            raise LookupError(f"攻击链不存在: {incident_id!r}")

        nodes: dict[tuple[str, str], dict[str, Any]] = {}
        links: dict[tuple[str, str, str], dict[str, Any]] = {}

        for alert in self._alert_repo.list_by_incident(incident_id):
            events = self._alert_repo.get_evidence_events(alert.alert_id)
            for event in events:
                self._accumulate(nodes, links, event, alert)

        return {
            "incident_id": incident_id,
            "nodes": [self._finalize_node(node) for node in nodes.values()],
            "links": [self._finalize_link(link) for link in links.values()],
            "categories": [dict(category) for category in GRAPH_CATEGORIES],
        }

    # ------------------------------------------------------------------ 内部实现

    def _accumulate(
        self,
        nodes: dict[tuple[str, str], dict[str, Any]],
        links: dict[tuple[str, str, str], dict[str, Any]],
        event: NormalizedEventORM,
        alert: AlertORM,
    ) -> None:
        """把单个证据事件抽取成节点与边，累加进聚合字典。"""
        risk = _merge_risk(alert.risk_domain or "neutral", event.risk_domain or "neutral")
        action = event.action or ""

        ip_node = self._add_node(nodes, "ip", event.source_ip, event.event_id, risk)
        user_node = self._add_node(nodes, "user", event.actor_user, event.event_id, risk)
        process_node = self._add_node(nodes, "process", event.actor_process, event.event_id, risk)

        target_node: dict[str, Any] | None = None
        if event.resource_target:
            if event.resource_type == "file":
                target_node = self._add_node(
                    nodes, "file", event.resource_target, event.event_id, risk
                )
            elif event.resource_type == "device":
                target_node = self._add_node(
                    nodes, "device", event.resource_target, event.event_id, risk
                )

        if ip_node is not None and user_node is not None:
            self._add_link(
                links, ip_node, user_node, _ip_user_label(action), event.event_id, alert.alert_id, risk
            )
        if user_node is not None and process_node is not None:
            self._add_link(
                links,
                user_node,
                process_node,
                _user_process_label(action),
                event.event_id,
                alert.alert_id,
                risk,
            )
        if process_node is not None and target_node is not None:
            self._add_link(
                links,
                process_node,
                target_node,
                _resource_label(action),
                event.event_id,
                alert.alert_id,
                risk,
            )

    @staticmethod
    def _add_node(
        nodes: dict[tuple[str, str], dict[str, Any]],
        category: str,
        name: str | None,
        event_id: str,
        risk: str,
    ) -> dict[str, Any] | None:
        """按 ``(category, name)`` 合并节点；``name`` 为空则不建节点。"""
        if not name:
            return None
        key = (category, name)
        node = nodes.get(key)
        if node is None:
            node = {
                "id": f"{category}:{name}",
                "name": name,
                "category": category,
                "risk_domain": "neutral",
                "event_ids": [],
                "_seen": set(),
            }
            nodes[key] = node
        node["risk_domain"] = _merge_risk(node["risk_domain"], risk)
        if event_id not in node["_seen"]:
            node["_seen"].add(event_id)
            node["event_ids"].append(event_id)
        return node

    @staticmethod
    def _add_link(
        links: dict[tuple[str, str, str], dict[str, Any]],
        source: dict[str, Any],
        target: dict[str, Any],
        label: str,
        event_id: str,
        alert_id: str,
        risk: str,
    ) -> None:
        """按 ``(source_id, target_id, label)`` 合并有向边。"""
        if source["id"] == target["id"]:
            return
        key = (source["id"], target["id"], label)
        link = links.get(key)
        if link is None:
            link = {
                "source": source["id"],
                "target": target["id"],
                "label": label,
                "risk_domain": "neutral",
                "_events": set(),
                "_alerts": set(),
            }
            links[key] = link
        link["risk_domain"] = _merge_risk(link["risk_domain"], risk)
        link["_events"].add(event_id)
        link["_alerts"].add(alert_id)

    @staticmethod
    def _finalize_node(node: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": node["id"],
            "name": node["name"],
            "category": node["category"],
            "value": len(node["event_ids"]),
            "risk_domain": node["risk_domain"],
            "event_ids": list(node["event_ids"]),
        }

    @staticmethod
    def _finalize_link(link: dict[str, Any]) -> dict[str, Any]:
        return {
            "source": link["source"],
            "target": link["target"],
            "label": link["label"],
            "value": len(link["_events"]),
            "risk_domain": link["risk_domain"],
            "alert_ids": sorted(link["_alerts"]),
        }


__all__ = ["GRAPH_CATEGORIES", "IncidentGraphService"]
