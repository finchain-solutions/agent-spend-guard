"""The rules: a pure function from (policy, request, usage, time) to findings.

No I/O here, so every rule is easy to test and to read in a security review.
A finding either DENIES the payment or sends it for human REVIEW.
"""
import time
from dataclasses import dataclass

from .money import fmt
from .policy import merchant_matches

DENY = "deny"
REVIEW = "review"

APPROVED = "approved"
PENDING_APPROVAL = "pending_approval"
DENIED = "denied"


@dataclass(frozen=True)
class PaymentRequest:
    agent_id: str
    amount: int
    currency: str
    merchant: str
    category: str
    purpose: str = ""


@dataclass(frozen=True)
class Usage:
    """Money already committed (captured + held) in each window, in minor units."""
    agent_day: int = 0
    agent_month: int = 0
    team_day: int = 0
    team_month: int = 0
    org_day: int = 0
    org_month: int = 0
    transactions_last_hour: int = 0
    same_merchant_recent: int = 0  # within the split window
    merchant_seen_before: bool = False


@dataclass(frozen=True)
class Finding:
    rule: str
    effect: str
    message: str

    def to_dict(self) -> dict:
        return {"rule": self.rule, "effect": self.effect, "message": self.message}


def evaluate(policies, agent, req: PaymentRequest, usage: Usage, now: float, frozen: bool = False) -> list:
    findings = []
    cur = policies.currency

    def deny(rule, message):
        findings.append(Finding(rule, DENY, message))

    def review(rule, message):
        findings.append(Finding(rule, REVIEW, message))

    if frozen:
        deny("agent_frozen", "This agent is frozen by an administrator")
    if req.currency != cur:
        deny("currency", f"Only {cur} is allowed, got {req.currency}")
        return findings  # amounts below would be compared across currencies
    if req.amount <= 0:
        deny("amount", "Amount must be positive")
        return findings

    # What and where
    if req.category in agent.blocked_categories:
        deny("blocked_category", f"Category '{req.category}' is blocked for this agent")
    elif agent.allowed_categories is not None and req.category not in agent.allowed_categories:
        deny("category_not_allowed", f"Category '{req.category}' is not in the allowed list")
    if merchant_matches(req.merchant, agent.blocked_merchants):
        deny("blocked_merchant", f"Merchant {req.merchant} is blocked")
    elif agent.allowed_merchants is not None and not merchant_matches(req.merchant, agent.allowed_merchants):
        deny("merchant_not_allowed", f"Merchant {req.merchant} is not in the allowed list")
    if agent.require_purpose and len(req.purpose.strip()) < 10:
        deny("purpose_required", "Describe the purpose of the payment (at least 10 characters)")

    # How much
    if agent.per_transaction_limit is not None and req.amount > agent.per_transaction_limit:
        deny("per_transaction_limit",
             f"{fmt(req.amount, cur)} exceeds the per-transaction limit of {fmt(agent.per_transaction_limit, cur)}")
    budgets = [
        ("agent_daily_budget", agent.daily_limit, usage.agent_day, "agent daily"),
        ("agent_monthly_budget", agent.monthly_limit, usage.agent_month, "agent monthly"),
    ]
    team = policies.teams.get(agent.team) if agent.team else None
    if team is not None:
        budgets += [("team_daily_budget", team.daily, usage.team_day, f"team '{agent.team}' daily"),
                    ("team_monthly_budget", team.monthly, usage.team_month, f"team '{agent.team}' monthly")]
    budgets += [("org_daily_budget", policies.org.daily, usage.org_day, "organisation daily"),
                ("org_monthly_budget", policies.org.monthly, usage.org_month, "organisation monthly")]
    for rule, limit, used, label in budgets:
        if limit is not None and used + req.amount > limit:
            deny(rule, f"Would exceed the {label} budget: {fmt(used, cur)} of {fmt(limit, cur)} already "
                       f"committed, {fmt(max(0, limit - used), cur)} left")

    # How often and when
    if agent.max_transactions_per_hour is not None and usage.transactions_last_hour >= agent.max_transactions_per_hour:
        deny("velocity", f"More than {agent.max_transactions_per_hour} payment requests in the last hour")
    if agent.allowed_hours_utc is not None:
        hour = time.gmtime(now).tm_hour
        start, end = agent.allowed_hours_utc
        inside = start <= hour < end if start < end else (hour >= start or hour < end)
        if not inside:
            deny("outside_hours", f"Payments are allowed only between {start:02d}:00 and {end:02d}:00 UTC")

    # Needs a human
    if agent.approval_above is not None:
        if req.amount > agent.approval_above:
            review("approval_threshold", f"Amounts above {fmt(agent.approval_above, cur)} need human approval")
        elif usage.same_merchant_recent + req.amount > agent.approval_above:
            review("split_purchase",
                   f"Together with {fmt(usage.same_merchant_recent, cur)} to {req.merchant} in the last "
                   f"{agent.split_window_seconds // 60} minutes this exceeds the approval threshold")
    if agent.new_merchant_approval and not usage.merchant_seen_before:
        review("new_merchant", f"First payment to {req.merchant}")
    return findings


def decide(findings) -> str:
    if any(f.effect == DENY for f in findings):
        return DENIED
    if any(f.effect == REVIEW for f in findings):
        return PENDING_APPROVAL
    return APPROVED
