"""Optional bidirectional protocol bridges (MCP, A2A, AG-UI/A2UI, OpenAPI/HTTP, LLM providers)."""
from .a2a import A2ABridge, wrap_a2a_peer
from .agui import AGUIBridge
from .host import ToolHostAdapter
from .http import wrap_http_endpoint, wrap_openapi_spec
from .mcp import (
    AsyncMcpHttpClient,
    McpHttpClient,
    parse_www_authenticate,
    McpStdioClient,
    connect_mcp_config,
    effect_to_mcp_annotations,
    handle_inbound_mcp_jsonrpc,
    map_mcp_annotations_to_effect,
    serve_mcp_stdio,
    wrap_mcp_server,
    wrap_mcp_tool,
)
from .mcp_proxy import McpGuardHttpServer, McpGuardProxy
from .providers import export_tools_anthropic, export_tools_gemini, export_tools_openai

__all__ = [
    "A2ABridge",
    "AGUIBridge",
    "AsyncMcpHttpClient",
    "McpGuardHttpServer",
    "McpGuardProxy",
    "McpHttpClient",
    "parse_www_authenticate",
    "McpStdioClient",
    "ToolHostAdapter",
    "connect_mcp_config",
    "effect_to_mcp_annotations",
    "export_tools_anthropic",
    "export_tools_gemini",
    "export_tools_openai",
    "handle_inbound_mcp_jsonrpc",
    "map_mcp_annotations_to_effect",
    "serve_mcp_stdio",
    "wrap_a2a_peer",
    "wrap_http_endpoint",
    "wrap_mcp_server",
    "wrap_mcp_tool",
    "wrap_openapi_spec",
]
