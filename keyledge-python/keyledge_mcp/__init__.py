"""Thin strictly offline local stdio MCP server for Keyledge release-evidence tools."""
from .server import McpServer, PROTOCOL_VERSION, SUPPORTED_PROTOCOLS, main, serve_stdio

__all__ = [
    "McpServer",
    "PROTOCOL_VERSION",
    "SUPPORTED_PROTOCOLS",
    "main",
    "serve_stdio",
]
