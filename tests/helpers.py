import copy

from spendguard import PolicySet, SpendGuard, Store

SECRET = "test-mandate-secret-0123456789abcdef"
AGENT = "bot"
PURPOSE = "Buy API credits for the nightly job"

BASE_POLICY = {
    "currency": "USD",
    "org": {"daily_limit": "1000.00", "monthly_limit": "5000.00"},
    "teams": {"research": {"daily_limit": "300.00"}},
    "agents": {
        AGENT: {
            "team": "research",
            "per_transaction_limit": "100.00",
            "daily_limit": "150.00",
            "monthly_limit": "1000.00",
            "approval_above": "50.00",
            "allowed_categories": ["software", "data"],
            "blocked_categories": ["gift_cards"],
            "new_merchant_approval": False,
            "max_transactions_per_hour": 20,
        },
        "other": {"team": "research", "daily_limit": "250.00", "new_merchant_approval": False},
    },
}


class Clock:
    def __init__(self, now=1_765_440_000.0):  # 2025-12-11 08:00 UTC
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_guard(changes=None, agent_changes=None, store=None):
    data = copy.deepcopy(BASE_POLICY)
    data.update(changes or {})
    data["agents"][AGENT].update(agent_changes or {})
    clock = Clock()
    guard = SpendGuard(store or Store(), PolicySet.from_dict(data), SECRET, clock=clock)
    return guard, clock


def pay(guard, amount="10.00", merchant="api.vendor.com", category="software", purpose=PURPOSE, agent=AGENT, **kw):
    return guard.request_payment(agent, amount, "USD", merchant, category, purpose, **kw)


def rules(view):
    return [r["rule"] for r in view["reasons"]]
