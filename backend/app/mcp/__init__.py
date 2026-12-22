"""LogSentinel Model Context Protocol (MCP) server package."""

from app.mcp.server import (
    DEFAULT_PROTOCOL_VERSION,
    MCP_PROMPTS,
    MCP_RESOURCE_TEMPLATES,
    MCP_RESOURCES,
    MCP_TOOLS,
    SERVER_NAME,
    SUPPORTED_PROTOCOL_VERSIONS,
    LogSentinelMcpServer,
)

__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "LogSentinelMcpServer",
    "MCP_PROMPTS",
    "MCP_RESOURCES",
    "MCP_RESOURCE_TEMPLATES",
    "MCP_TOOLS",
    "SERVER_NAME",
    "SUPPORTED_PROTOCOL_VERSIONS",
]
