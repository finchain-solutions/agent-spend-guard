"""Spending policies, loaded from JSON and validated strictly.

A typo in a policy file ("daily_limt") must not silently remove a limit, so
unknown keys are errors, not warnings.
"""
import re
from dataclasses import dataclass

from .money import to_minor


class PolicyError(ValueError):
    pass


_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def normalize_merchant(value) -> str:
    """'https://www.Shop.example.com/cart?x=1' -> 'shop.example.com'."""
    text = str(value or "").strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    text = text.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")
    if text.startswith("www."):
        text = text[4:]
    if not _DOMAIN.match(text):
        raise ValueError(f"Merchant must be a domain name, got {value!r}")
    return text


def normalize_category(value) -> str:
    text = re.sub(r"[\s-]+", "_", str(value or "").strip().lower())
    if not re.fullmatch(r"[a-z0-9_]{1,40}", text):
        raise ValueError(f"Invalid category: {value!r}")
    return text


def merchant_matches(merchant: str, patterns) -> bool:
    """'api.vendor.com' matches 'vendor.com'; 'evilvendor.com' does not."""
    return any(merchant == p or merchant.endswith("." + p) for p in patterns)


@dataclass(frozen=True)
class Limits:
    daily: int | None = None
    monthly: int | None = None


@dataclass(frozen=True)
class AgentPolicy:
    agent_id: str
    team: str | None = None
    per_transaction_limit: int | None = None
    daily_limit: int | None = None
    monthly_limit: int | None = None
    approval_above: int | None = None
    allowed_categories: frozenset | None = None
    blocked_categories: frozenset = frozenset()
    allowed_merchants: frozenset | None = None
    blocked_merchants: frozenset = frozenset()
    new_merchant_approval: bool = True
    split_window_seconds: int = 900
    max_transactions_per_hour: int | None = None
    allowed_hours_utc: tuple | None = None
    require_purpose: bool = True
    mandate_ttl_seconds: int = 600


@dataclass(frozen=True)
class PolicySet:
    currency: str
    org: Limits
    teams: dict
    agents: dict
    approval_ttl_seconds: int = 3600

    def agent(self, agent_id: str):
        return self.agents.get(agent_id)

    @classmethod
    def from_dict(cls, data: dict) -> "PolicySet":
        try:
            return _parse(data)
        except PolicyError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicyError(str(exc)) from None


def _check_keys(where: str, data: dict, allowed: set) -> None:
    if not isinstance(data, dict):
        raise PolicyError(f"{where} must be an object")
    unknown = set(data) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown keys {sorted(unknown)}")


def _amount(value, currency):
    if value is None:
        return None
    minor = to_minor(value, currency)
    if minor < 0:
        raise PolicyError("Limits cannot be negative")
    return minor


def _limits(where, data, currency) -> Limits:
    _check_keys(where, data, {"daily_limit", "monthly_limit"})
    return Limits(_amount(data.get("daily_limit"), currency), _amount(data.get("monthly_limit"), currency))


_AGENT_KEYS = {
    "team", "per_transaction_limit", "daily_limit", "monthly_limit", "approval_above",
    "allowed_categories", "blocked_categories", "allowed_merchants", "blocked_merchants",
    "new_merchant_approval", "split_window_seconds", "max_transactions_per_hour",
    "allowed_hours_utc", "require_purpose", "mandate_ttl_seconds",
}


def _parse(data) -> PolicySet:
    _check_keys("policy", data, {"currency", "org", "teams", "agents", "approval_ttl_seconds"})
    currency = str(data["currency"]).upper()
    to_minor("0", currency)  # validates the code
    org = _limits("org", data.get("org", {}), currency)
    teams = {name: _limits(f"teams.{name}", t, currency) for name, t in data.get("teams", {}).items()}
    agents = {}
    for agent_id, a in data["agents"].items():
        where = f"agents.{agent_id}"
        if not _ID.match(agent_id):
            raise PolicyError(f"{where}: invalid agent id")
        _check_keys(where, a, _AGENT_KEYS)
        team = a.get("team")
        if team is not None and team not in teams:
            raise PolicyError(f"{where}: team {team!r} is not defined in teams")
        hours = a.get("allowed_hours_utc")
        if hours is not None:
            if (not isinstance(hours, list) or len(hours) != 2
                    or not all(isinstance(h, int) and 0 <= h <= 24 for h in hours) or hours[0] == hours[1]):
                raise PolicyError(f"{where}: allowed_hours_utc must be [start, end] hours, e.g. [8, 20]")
            hours = tuple(hours)
        allowed_cats = a.get("allowed_categories")
        allowed_merch = a.get("allowed_merchants")
        policy = AgentPolicy(
            agent_id=agent_id,
            team=team,
            per_transaction_limit=_amount(a.get("per_transaction_limit"), currency),
            daily_limit=_amount(a.get("daily_limit"), currency),
            monthly_limit=_amount(a.get("monthly_limit"), currency),
            approval_above=_amount(a.get("approval_above"), currency),
            allowed_categories=None if allowed_cats is None else frozenset(map(normalize_category, allowed_cats)),
            blocked_categories=frozenset(map(normalize_category, a.get("blocked_categories", []))),
            allowed_merchants=None if allowed_merch is None else frozenset(map(normalize_merchant, allowed_merch)),
            blocked_merchants=frozenset(map(normalize_merchant, a.get("blocked_merchants", []))),
            new_merchant_approval=bool(a.get("new_merchant_approval", True)),
            split_window_seconds=int(a.get("split_window_seconds", 900)),
            max_transactions_per_hour=a.get("max_transactions_per_hour"),
            allowed_hours_utc=hours,
            require_purpose=bool(a.get("require_purpose", True)),
            mandate_ttl_seconds=int(a.get("mandate_ttl_seconds", 600)),
        )
        if not 30 <= policy.mandate_ttl_seconds <= 86400:
            raise PolicyError(f"{where}: mandate_ttl_seconds must be between 30 and 86400")
        agents[agent_id] = policy
    if not agents:
        raise PolicyError("policy defines no agents")
    ttl = int(data.get("approval_ttl_seconds", 3600))
    if not 60 <= ttl <= 7 * 86400:
        raise PolicyError("approval_ttl_seconds must be between 60 and 604800")
    return PolicySet(currency=currency, org=org, teams=teams, agents=agents, approval_ttl_seconds=ttl)
