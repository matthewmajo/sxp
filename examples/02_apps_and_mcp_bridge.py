"""Example 2: FastMCP-Style AppConnector + 1-Line Bidirectional MCP Bridge."""
from sxp import AgentKernel, AppConnector, EffectClass, HardRail
from sxp.bridges.mcp import handle_inbound_mcp_jsonrpc


def main() -> None:
    app = AppConnector("notes", summary="Local markdown notes", untrusted=False)

    @app.tool(effect=EffectClass.READ)
    def search_notes(query: str, limit: int = 5):
        """Search saved markdown notes."""
        return {"query": query, "hits": [f"note_{i}.md" for i in range(limit)]}

    @app.uri("app://notes/index")
    def read_index():
        return {"count": 2, "files": ["roadmap.md", "spec.md"]}

    kernel = AgentKernel(agent_id="workspace", rails=[HardRail.require_preview_for_writes()])
    kernel.connect_app(app)

    # Expose immediately to Cursor / VS Code / Claude Desktop via self-describing 2-tool progressive facade
    resp = handle_inbound_mcp_jsonrpc(kernel, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, progressive_facade=True)
    print("MCP Progressive Facade:", [t["name"] for t in resp["result"]["tools"]])
    print("Facade description:", resp["result"]["tools"][0]["description"])


if __name__ == "__main__":
    main()
