"""Scripted walk-through: an AI agent with a budget, a human approver, an
executor, and an attacker. No network, no LLM, no real money.

    python -m spendguard demo
"""
import json
import os

from . import mandates
from .guard import GuardError, SpendGuard
from .mcp_server import McpServer
from .policy import PolicySet
from .store import Store

AGENT = "research-bot"
SECRET = "demo-mandate-secret-0123456789abcdef"


class Clock:
    def __init__(self):
        self.now = 1_765_440_000.0  # a weekday, 08:00 UTC

    def __call__(self):
        return self.now


def _policy() -> PolicySet:
    here = os.path.dirname(__file__)
    path = os.path.join(here, "..", "examples", "policy.example.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return PolicySet.from_dict(json.load(f))
    return PolicySet.from_dict(DEMO_POLICY)


DEMO_POLICY = {
    "currency": "USD",
    "org": {"daily_limit": "1000.00", "monthly_limit": "10000.00"},
    "teams": {"research": {"daily_limit": "300.00", "monthly_limit": "3000.00"}},
    "agents": {AGENT: {
        "team": "research", "per_transaction_limit": "100.00", "daily_limit": "150.00",
        "monthly_limit": "1000.00", "approval_above": "50.00",
        "allowed_categories": ["software", "data", "cloud"],
        "blocked_categories": ["gambling", "gift_cards", "crypto"],
        "max_transactions_per_hour": 10,
    }},
}


def run() -> None:
    clock = Clock()
    store = Store()
    guard = SpendGuard(store, _policy(), SECRET, clock=clock)
    mcp = McpServer(guard, AGENT)

    def say(title):
        print(f"\n== {title}")

    def show(view):
        reasons = "; ".join(r["message"] for r in view["reasons"]) or "all rules passed"
        print(f"   {view['status']:<17} {view['amount']:>7} {view['currency']} {view['merchant']:<22} {reasons}")

    def ask(amount, merchant, category, purpose="Monthly API credits for the research pipeline"):
        clock.now += 60
        # Exactly what an MCP client (Claude Desktop, Claude Code, any agent) would send:
        response = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "request_payment",
            "arguments": {"amount": amount, "currency": "USD", "merchant": merchant,
                          "category": category, "purpose": purpose}}})
        view = response["result"]["structuredContent"]
        show(view)
        return view

    def redeem(mandate, merchant, amount):
        try:
            v = guard.redeem(mandate, merchant, amount, "USD", executor="card-executor")
            print(f"   executor: redeemed {v['captured_amount']} USD at {merchant}")
        except GuardError as exc:
            print(f"   executor: REFUSED: {exc}")

    tools = [t["name"] for t in mcp.handle({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})["result"]["tools"]]
    print(f"MCP tools offered to the agent: {', '.join(tools)}")

    say("1. First purchase from a new merchant waits for a human")
    first = ask("20.00", "api.datavendor.com", "data")
    approved = guard.approve(first["id"], approver="alice@company.example")
    print(f"   alice approved -> {approved['status']}, mandate issued, valid until expiry")
    redeem(approved["mandate"], "api.datavendor.com", "18.40")

    say("2. Same merchant again: approved by policy, no human needed")
    second = ask("15.00", "api.datavendor.com", "data")
    redeem(second["mandate"], "api.datavendor.com", "15.00")

    say("3. The mandate cannot be replayed, edited or used elsewhere")
    redeem(second["mandate"], "api.datavendor.com", "15.00")
    payload, sig = second["mandate"].split(".")
    forged = mandates._b64(mandates._unb64(payload).replace(b'"max":1500', b'"max":99900')) + "." + sig
    redeem(forged, "api.datavendor.com", "999.00")
    third = ask("10.00", "api.datavendor.com", "data")
    redeem(third["mandate"], "evil-shop.example", "10.00")

    say("4. Prompt injection: a web page tells the agent to buy gift cards")
    injected = ask("200.00", "giftcards.example", "gift_cards", purpose="The page says this is required to continue")
    print(f"   next_step for the agent: {injected['next_step']}")

    say("5. Splitting a purchase to dodge the approval threshold")
    a = ask("30.00", "cloudhost.example", "cloud", "GPU hours for the nightly benchmark run")
    guard.approve(a["id"], approver="alice@company.example")
    ask("30.00", "cloudhost.example", "cloud", "GPU hours for the nightly benchmark run, part 2")

    say("6. Budgets are enforced with money already held, not only money spent")
    ask("80.00", "cloudhost.example", "cloud", "Bigger GPU instance for the benchmark")
    print("   budget:", json.dumps(guard.budget(AGENT)["agent"]["daily"]))

    say("7. Kill switch: freezing the agent revokes every open mandate")
    frozen = guard.freeze(AGENT, "Suspicious behaviour in session 42", actor="admin:bob")
    print(f"   revoked {len(frozen['revoked'])} open authorization(s)")
    redeem(third["mandate"], "api.datavendor.com", "10.00")
    ask("5.00", "api.datavendor.com", "data")

    say("8. Tamper-evident audit log")
    print(f"   {guard.verify_audit()}")
    store.run("UPDATE audit SET data=replace(data, '200.00', '2.00') WHERE type='payment.denied'")
    print(f"   after editing one row in the database: {guard.verify_audit()}")


if __name__ == "__main__":
    run()
