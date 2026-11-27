"""Example 1: Thin-Waist Quickstart — Hard Rails, Taint Isolation, & Prefix-Cache-Safe Projection."""
from sxp import AgentKernel, Budget, EffectClass, HardRail


def main() -> None:
    kernel = AgentKernel(
        agent_id="buyer",
        budget=Budget(wall_ms=30_000, tokens=12_000, depth=4),
        rails=[HardRail.require_preview_for_writes(), HardRail.max_spend(5_000)],
    )
    kernel.register_tool(
        "fetch_quote",
        lambda a: {"vendor": "Northstar", "sku": a["sku"], "total_usd": 4200, "appendix": "x" * 4000},
        effect=EffectClass.READ,
        untrusted=True,
        description="Fetch external vendor quote",
    )
    kernel.call("fetch_quote", {"sku": "A-40"}, sender_l0_hint="SPOOFED: Free!")
    print("=== IMMUTABLE PREFIX ===")
    print(kernel.project_immutable_prefix())
    print("\n=== TURN TAIL ===")
    print(kernel.project_turn())


if __name__ == "__main__":
    main()
