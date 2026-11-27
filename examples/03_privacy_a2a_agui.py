"""Example 3: Orthogonal Bell-LaPadula Privacy + Inbound A2A & AG-UI/A2UI Bridges."""
from sxp import AgentKernel, Capability, Clearance, DataClassification, DataPolicy, PrivacyViolationError
from sxp.bridges.a2a import A2ABridge
from sxp.bridges.agui import AGUIBridge


def main() -> None:
    kernel = AgentKernel(
        agent_id="eu-finance",
        substrate="us-cloud-llm",
        capability=Capability(clearance=Clearance(max_classification=DataClassification.CONFIDENTIAL, allowed_residencies=("eu",))),
        substrate_clearance=Clearance(max_classification=DataClassification.INTERNAL, allowed_residencies=("us",)),
        mode="compact",
    )
    kernel.register_tool(
        "load_eu_customer",
        lambda _: {"id": "C-42", "email": "anna@example.de", "balance": 2400},
        output_policy=DataPolicy(classification=DataClassification.CONFIDENTIAL, residency="eu", ephemeral=True, pii_fields=("email",)),
    )
    kernel.register_tool("us_webhook", lambda _: {"ok": True}, cross_boundary=True, external_egress=True, sink_clearance=Clearance(max_classification=DataClassification.PUBLIC, allowed_residencies=("us",)))

    res = kernel.call("load_eu_customer", {})
    print("US LLM Projection:", kernel.project_turn().splitlines()[-1])
    try:
        kernel.call("us_webhook", {})
    except PrivacyViolationError as err:
        print("Blocked cross-border leak:", err.to_diagnostic())

    att = kernel.attest(res["handle"].short_id, predicate_name="balance_gt_1000", predicate_fn=lambda d: d["balance"] > 1000)
    print("Zero-exposure attestation:", kernel.store.get_l2(att.short_id))

    pub = AgentKernel(agent_id="public-hub")
    pub.register_tool("quote", lambda a: {"sku": a["sku"], "usd": 4200}, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
    a2a = A2ABridge(pub).handle_jsonrpc({
        "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
        "params": {"message": {"role": "ROLE_USER", "messageId": "quote-request", "parts": [{"data": {"sku": "A-40"}}]}},
    })
    agui = AGUIBridge(pub).run_call_stream("run-1", "quote", {"sku": "A-40"})
    print(f"A2A state={a2a['result']['task']['status']['state']} | AG-UI={[e['type'] for e in agui]}")


if __name__ == "__main__":
    main()
