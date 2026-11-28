"""Example 5: Crash-Durable SQLiteStateStore (survives worker restarts) & @kernel.tool Ergonomics."""
import tempfile
from sxp import AgentKernel, Capability, EffectClass, HardRail, HardRailViolationError, SQLiteStateStore


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = f"{tmp}/sxp_state.sqlite"

        # Worker 1 spends $3,500 against a $5,000 cumulative cap, then restarts
        s1 = SQLiteStateStore(db)
        k1 = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), state_store=s1, rails=[HardRail.max_spend(5_000, "amount")])

        @k1.tool(effect=EffectClass.IDEMPOTENT)
        def pay_invoice(amount: int) -> dict:
            """Pay a vendor invoice."""
            return {"paid": amount}

        k1.call("pay_invoice", {"amount": 3500})
        s1.close()

        # Worker 2 boots fresh on the same SQLiteStateStore -> cumulative $5,000 cap STILL holds!
        s2 = SQLiteStateStore(db)
        try:
            k2 = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), state_store=s2, rails=[HardRail.max_spend(5_000, "amount")])
            k2.register_tool("pay_invoice", lambda a: {"paid": a["amount"]}, effect=EffectClass.IDEMPOTENT)
            try:
                k2.call("pay_invoice", {"amount": 2000})
            except HardRailViolationError as err:
                print("Durable rail survived restart:", err.to_diagnostic())
        finally:
            s2.close()


if __name__ == "__main__":
    main()
