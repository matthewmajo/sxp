"""Native tool schema exporters for OpenAI, Anthropic, and Gemini."""
from __future__ import annotations
from typing import Any, Dict, List, Optional


def export_tools_openai(kernel: Any, *, query: Optional[str] = None, max_tools: int = 6, flat: Optional[bool] = None) -> List[Dict[str, Any]]:
    return [
        {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
        for t in kernel.export_active_tools(query=query, max_tools=max_tools, flat=flat)
    ]


def export_tools_anthropic(kernel: Any, *, query: Optional[str] = None, max_tools: int = 6, flat: Optional[bool] = None) -> List[Dict[str, Any]]:
    return [
        {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
        for t in kernel.export_active_tools(query=query, max_tools=max_tools, flat=flat)
    ]


def export_tools_gemini(kernel: Any, *, query: Optional[str] = None, max_tools: int = 6, flat: Optional[bool] = None) -> List[Dict[str, Any]]:
    return [
        {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}
        for t in kernel.export_active_tools(query=query, max_tools=max_tools, flat=flat)
    ]
