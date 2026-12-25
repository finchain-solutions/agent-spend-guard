"""SpendGuard: the service that stands between AI agents and money.

    agent ──request_payment──► SpendGuard ──approved──► mandate ──► payment executor ──► card / wallet
                                   │ pending                          redeem(mandate) once
                                   ▼
                              human approves or rejects

Agents never hold card numbers or keys. They ask; the guard checks the policy,
reserves budget atomically, and either denies, asks a human, or issues a
single-use mandate the executor redeems.
"""
import calendar
import hashlib
import json
import secrets
import time

from . import mandates
from .money import fmt, plain, to_minor
from .policy import normalize_category, normalize_merchant
from .rules import APPROVED, DENIED, PENDING_APPROVAL, PaymentRequest, Usage, decide, evaluate

CAPTURED = "captured"
REJECTED = "rejected"
VOIDED = "voided"
EXPIRED = "expired"

NEXT_STEP = {
    APPROVED: "Approved. Give the mandate to the payment executor before it expires. It works once, "
              "for this merchant and up to this amount.",
    PENDING_APPROVAL: "Waiting for a human to approve. Check later with get_payment_status. Do not retry "
                      "with a different amount, merchant or category, and do not split the purchase.",
    DENIED: "Not allowed by policy. Do not retry it in another form. Tell the user what was blocked and why.",
    CAPTURED: "Paid.",
    REJECTED: "A human rejected this payment. Do not retry it.",
    VOIDED: "Cancelled. No money will move.",
    EXPIRED: "Expired before it was used. Request again only if the user still wants it.",
}


class GuardError(Exception):
    status = 400


class Forbidden(GuardError):
    status = 403


class NotFound(GuardError):
    status = 404


class Conflict(GuardError):
    status = 409


def _month_start(now: float) -> float:
    t = time.gmtime(now)
    return float(calendar.timegm((t.tm_year, t.tm_mon, 1, 0, 0, 0)))


class SpendGuard:
    def __init__(self, store, policies, mandate_secret, clock=time.time):
        mandates._key(mandate_secret)  # fail fast on a weak secret
        self.store = store
        self.policies = policies
        self.secret = mandate_secret
        self.clock = clock

    # -- for agents -------------------------------------------------------
    def request_payment(self, agent_id, amount, currency, merchant, category, purpose="",
                        idempotency_key=None) -> dict:
        now = self.clock()
        agent = self.policies.agent(agent_id)
        if agent is None:
            raise Forbidden("Unknown agent")
        try:
            currency = str(currency).strip().upper()
            minor = to_minor(amount, currency)
            merchant = normalize_merchant(merchant)
            category = normalize_category(category)
        except (TypeError, ValueError) as exc:
            raise GuardError(str(exc)) from None
        purpose = str(purpose or "").strip()[:500]
        key = None if idempotency_key in (None, "") else str(idempotency_key)
        if key is not None and len(key) > 128:  # cutting it could make two different payments share a key
            raise GuardError("idempotency_key must be at most 128 characters")
        fingerprint = hashlib.sha256(json.dumps([minor, currency, merchant, category, purpose]).encode()).hexdigest()

        with self.store.transaction():
            self._expire(now)
            if key is not None:
                existing = self.store.find_by_idempotency(agent_id, key)
                if existing is not None:
                    if existing["fingerprint"] != fingerprint:
                        raise Conflict("idempotency_key was already used for a different payment")
                    return self._view(existing, now)

            request = PaymentRequest(agent_id, minor, currency, merchant, category, purpose)
            findings = evaluate(self.policies, agent, request, self._usage(agent, merchant, now), now,
                                frozen=self.store.is_frozen(agent_id))
            status = decide(findings)
            auth = {
                "id": "auth_" + secrets.token_hex(10), "agent_id": agent_id, "team": agent.team,
                "idem_key": key, "fingerprint": fingerprint, "amount": minor, "currency": currency,
                "merchant": merchant, "category": category, "purpose": purpose, "status": status,
                "findings": json.dumps([f.to_dict() for f in findings]), "created_at": now,
                "nonce": secrets.token_hex(8),
            }
            if status == APPROVED:
                auth.update(decided_at=now, decided_by="policy", approved_at=now,
                            expires_at=now + agent.mandate_ttl_seconds)
            elif status == PENDING_APPROVAL:
                auth.update(expires_at=now + self.policies.approval_ttl_seconds)
            else:
                auth.update(decided_at=now, decided_by="policy")
            self.store.insert_authorization(auth)
            self.store.audit(f"payment.{status}", f"agent:{agent_id}", {
                "amount": fmt(minor, currency), "merchant": merchant, "category": category,
                "purpose": purpose, "findings": [f.to_dict() for f in findings],
            }, now, agent_id, auth["id"])
            return self._view(self.store.get_authorization(auth["id"]), now)

    def status(self, auth_id: str, agent_id=None) -> dict:
        now = self.clock()
        with self.store.transaction():
            self._expire(now)
            auth = self.store.get_authorization(auth_id)
        if auth is None or (agent_id is not None and auth["agent_id"] != agent_id):
            raise NotFound("Authorization not found")
        return self._view(auth, now)

    def budget(self, agent_id: str) -> dict:
        now = self.clock()
        agent = self.policies.agent(agent_id)
        if agent is None:
            raise Forbidden("Unknown agent")
        cur = self.policies.currency
        day, month = float(int(now // 86400) * 86400), _month_start(now)
        s = self.store

        def line(limit, used):
            return {"limit": None if limit is None else plain(limit, cur), "committed": plain(used, cur),
                    "remaining": None if limit is None else plain(max(0, limit - used), cur)}

        out = {
            "currency": cur, "frozen": s.is_frozen(agent_id),
            "per_transaction_limit": None if agent.per_transaction_limit is None else plain(agent.per_transaction_limit, cur),
            "approval_above": None if agent.approval_above is None else plain(agent.approval_above, cur),
            "agent": {"daily": line(agent.daily_limit, s.committed(day, agent_id=agent_id)),
                      "monthly": line(agent.monthly_limit, s.committed(month, agent_id=agent_id))},
            "org": {"daily": line(self.policies.org.daily, s.committed(day)),
                    "monthly": line(self.policies.org.monthly, s.committed(month))},
        }
        if agent.team:
            team = self.policies.teams[agent.team]
            out["team"] = {"name": agent.team,
                           "daily": line(team.daily, s.committed(day, team=agent.team)),
                           "monthly": line(team.monthly, s.committed(month, team=agent.team))}
        return out

    # -- for humans -------------------------------------------------------
    def pending(self) -> list:
        now = self.clock()
        with self.store.transaction():
            self._expire(now)
        return [self._view(a, now) for a in self.store.list_authorizations(status=PENDING_APPROVAL)]

    def approve(self, auth_id: str, approver: str) -> dict:
        now = self.clock()
        with self.store.transaction():
            self._expire(now)
            auth = self._get(auth_id)
            if auth["status"] != PENDING_APPROVAL:
                raise Conflict(f"Authorization is {auth['status']}, not pending approval")
            if self.store.is_frozen(auth["agent_id"]):
                raise Conflict("Agent is frozen")
            agent = self.policies.agent(auth["agent_id"])
            ttl = agent.mandate_ttl_seconds if agent else 600
            self.store.update_authorization(auth_id, status=APPROVED, decided_at=now, decided_by=approver,
                                            approved_at=now, expires_at=now + ttl)
            self.store.audit("payment.approved_by_human", f"human:{approver}", {}, now, auth["agent_id"], auth_id)
            return self._view(self.store.get_authorization(auth_id), now)

    def reject(self, auth_id: str, approver: str, note: str = "") -> dict:
        now = self.clock()
        with self.store.transaction():
            self._expire(now)
            auth = self._get(auth_id)
            if auth["status"] != PENDING_APPROVAL:
                raise Conflict(f"Authorization is {auth['status']}, not pending approval")
            self.store.update_authorization(auth_id, status=REJECTED, decided_at=now, decided_by=approver)
            self.store.audit("payment.rejected", f"human:{approver}", {"note": str(note)[:500]}, now,
                             auth["agent_id"], auth_id)
            return self._view(self.store.get_authorization(auth_id), now)

    def freeze(self, agent_id: str, reason: str, actor: str) -> dict:
        """Kill switch: block new payments and revoke every open mandate of the agent."""
        now = self.clock()
        if self.policies.agent(agent_id) is None:
            raise NotFound("Unknown agent")
        with self.store.transaction():
            self.store.set_frozen(agent_id, True, reason, now)
            revoked = [a["id"] for a in self.store.list_authorizations(agent_id=agent_id, limit=10000)
                       if a["status"] in (APPROVED, PENDING_APPROVAL)]
            for auth_id in revoked:
                self.store.update_authorization(auth_id, status=VOIDED, decided_at=now, decided_by=actor)
            self.store.audit("agent.frozen", actor, {"reason": reason, "revoked": revoked}, now, agent_id)
        return {"agent_id": agent_id, "frozen": True, "revoked": revoked}

    def unfreeze(self, agent_id: str, actor: str) -> dict:
        now = self.clock()
        if self.policies.agent(agent_id) is None:
            raise NotFound("Unknown agent")
        with self.store.transaction():
            self.store.set_frozen(agent_id, False, None, now)
            self.store.audit("agent.unfrozen", actor, {}, now, agent_id)
        return {"agent_id": agent_id, "frozen": False}

    # -- for the payment executor ------------------------------------------
    def redeem(self, mandate: str, merchant, amount, currency, executor: str = "executor") -> dict:
        """Check a mandate and record the capture. Call it right before charging; it works once."""
        now = self.clock()
        try:
            payload = mandates.verify(self.secret, mandate, now)
        except mandates.MandateError as exc:
            raise Forbidden(str(exc)) from None
        try:
            merchant = normalize_merchant(merchant)
            currency = str(currency).strip().upper()
            minor = to_minor(amount, currency)
        except (TypeError, ValueError) as exc:
            raise GuardError(str(exc)) from None
        with self.store.transaction():
            self._expire(now)
            auth = self.store.get_authorization(payload["auth"])
            if auth is None or auth["nonce"] != payload["nonce"] or auth["agent_id"] != payload["agent"]:
                raise Forbidden("Mandate does not match any authorization")
            if auth["status"] == CAPTURED:
                raise Conflict("Mandate was already used")
            if auth["status"] != APPROVED:
                raise Conflict(f"Authorization is {auth['status']}")
            if merchant != auth["merchant"]:
                raise Forbidden(f"Mandate is for {auth['merchant']}, not {merchant}")
            if currency != auth["currency"]:
                raise Forbidden(f"Mandate is in {auth['currency']}")
            if not 0 < minor <= auth["amount"]:
                raise Forbidden(f"Amount must be above zero and at most {fmt(auth['amount'], auth['currency'])}")
            self.store.update_authorization(auth["id"], status=CAPTURED, captured_amount=minor, captured_at=now)
            self.store.audit("payment.captured", f"executor:{executor}", {"amount": fmt(minor, currency)},
                             now, auth["agent_id"], auth["id"])
            return self._view(self.store.get_authorization(auth["id"]), now)

    def void(self, auth_id: str, actor: str, agent_id=None) -> dict:
        now = self.clock()
        with self.store.transaction():
            self._expire(now)
            auth = self._get(auth_id)
            if agent_id is not None and auth["agent_id"] != agent_id:
                raise NotFound("Authorization not found")
            if auth["status"] not in (APPROVED, PENDING_APPROVAL):
                raise Conflict(f"Authorization is {auth['status']}")
            self.store.update_authorization(auth_id, status=VOIDED, decided_at=now, decided_by=actor)
            self.store.audit("payment.voided", actor, {}, now, auth["agent_id"], auth_id)
            return self._view(self.store.get_authorization(auth_id), now)

    def verify_audit(self) -> dict:
        return self.store.verify_audit()

    # -- internals --------------------------------------------------------
    def _get(self, auth_id):
        auth = self.store.get_authorization(auth_id)
        if auth is None:
            raise NotFound("Authorization not found")
        return auth

    def _usage(self, agent, merchant, now) -> Usage:
        s, day, month = self.store, float(int(now // 86400) * 86400), _month_start(now)
        team = agent.team
        return Usage(
            agent_day=s.committed(day, agent_id=agent.agent_id),
            agent_month=s.committed(month, agent_id=agent.agent_id),
            team_day=s.committed(day, team=team) if team else 0,
            team_month=s.committed(month, team=team) if team else 0,
            org_day=s.committed(day),
            org_month=s.committed(month),
            transactions_last_hour=s.count_requests(agent.agent_id, now - 3600),
            same_merchant_recent=s.merchant_committed(agent.agent_id, merchant, now - agent.split_window_seconds),
            merchant_seen_before=s.merchant_seen(agent.agent_id, merchant),
        )

    def _expire(self, now) -> None:
        for auth in self.store.stale(now):
            self.store.update_authorization(auth["id"], status=EXPIRED)
            self.store.audit("payment.expired", "system", {"was": auth["status"]}, now, auth["agent_id"], auth["id"])

    def _view(self, a: dict, now: float) -> dict:
        view = {
            "id": a["id"], "status": a["status"], "agent_id": a["agent_id"],
            "amount": plain(a["amount"], a["currency"]), "currency": a["currency"],
            "merchant": a["merchant"], "category": a["category"], "purpose": a["purpose"],
            "reasons": json.loads(a["findings"]), "created_at": int(a["created_at"]),
            "expires_at": int(a["expires_at"]) if a["expires_at"] else None,
            "decided_by": a["decided_by"], "next_step": NEXT_STEP.get(a["status"], ""),
        }
        if a["captured_amount"] is not None:
            view["captured_amount"] = plain(a["captured_amount"], a["currency"])
        if a["status"] == APPROVED and now < a["expires_at"]:
            view["mandate"] = mandates.issue(
                self.secret, authorization_id=a["id"], agent_id=a["agent_id"], merchant=a["merchant"],
                currency=a["currency"], max_amount=a["amount"], expires_at=a["expires_at"], nonce=a["nonce"])
        return view
