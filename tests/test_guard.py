import os
import tempfile
import threading
import unittest

from spendguard import Conflict, Forbidden, GuardError, NotFound, Store
from spendguard import mandates

from helpers import AGENT, make_guard, pay, rules


class LifecycleTest(unittest.TestCase):
    def test_approved_payment_is_redeemed_once(self):
        guard, _ = make_guard()
        view = pay(guard, "20.00")
        self.assertEqual(view["status"], "approved")
        done = guard.redeem(view["mandate"], "https://api.vendor.com/checkout", "18.50", "usd")
        self.assertEqual((done["status"], done["captured_amount"]), ("captured", "18.50"))
        with self.assertRaisesRegex(Conflict, "already used"):
            guard.redeem(view["mandate"], "api.vendor.com", "1.00", "USD")
        self.assertEqual(guard.budget(AGENT)["agent"]["daily"]["committed"], "18.50")

    def test_mandate_binding(self):
        guard, _ = make_guard()
        mandate = pay(guard, "20.00")["mandate"]
        with self.assertRaisesRegex(Forbidden, "not shop.example.com"):
            guard.redeem(mandate, "shop.example.com", "20.00", "USD")
        with self.assertRaisesRegex(Forbidden, "at most"):
            guard.redeem(mandate, "api.vendor.com", "20.01", "USD")
        with self.assertRaises(Forbidden):
            guard.redeem(mandate, "api.vendor.com", "20.00", "EUR")
        body, sig = mandate.split(".")
        tampered = mandates._b64(mandates._unb64(body).replace(b'"max":2000', b'"max":9000')) + "." + sig
        with self.assertRaisesRegex(Forbidden, "signature"):
            guard.redeem(tampered, "api.vendor.com", "90.00", "USD")
        with self.assertRaisesRegex(Forbidden, "Malformed"):
            guard.redeem("garbage", "api.vendor.com", "1.00", "USD")

    def test_mandate_expires_and_releases_budget(self):
        guard, clock = make_guard()
        view = pay(guard, "40.00")
        clock.advance(601)
        with self.assertRaisesRegex(Forbidden, "expired"):
            guard.redeem(view["mandate"], "api.vendor.com", "40.00", "USD")
        self.assertEqual(guard.status(view["id"])["status"], "expired")
        self.assertEqual(guard.budget(AGENT)["agent"]["daily"]["committed"], "0.00")

    def test_human_approval_flow(self):
        guard, clock = make_guard()
        view = pay(guard, "75.00")
        self.assertEqual((view["status"], rules(view)), ("pending_approval", ["approval_threshold"]))
        self.assertNotIn("mandate", view)
        self.assertEqual([p["id"] for p in guard.pending()], [view["id"]])
        # Pending payments hold budget, so the agent cannot spend it twice meanwhile
        self.assertEqual(guard.budget(AGENT)["agent"]["daily"]["remaining"], "75.00")
        approved = guard.approve(view["id"], "alice")
        self.assertEqual((approved["status"], approved["decided_by"]), ("approved", "alice"))
        self.assertIn("mandate", guard.status(view["id"], agent_id=AGENT))
        with self.assertRaises(Conflict):
            guard.approve(view["id"], "alice")
        rejected = guard.reject(pay(guard, "60.00")["id"], "alice", "not needed")
        self.assertEqual(rejected["status"], "rejected")
        expiring = pay(guard, "55.00")
        clock.advance(3601)
        with self.assertRaisesRegex(Conflict, "expired"):
            guard.approve(expiring["id"], "alice")

    def test_new_merchant_needs_human_once(self):
        guard, _ = make_guard(agent_changes={"new_merchant_approval": True})
        first = pay(guard, "5.00")
        self.assertEqual(rules(first), ["new_merchant"])
        guard.approve(first["id"], "alice")
        self.assertEqual(pay(guard, "5.00")["status"], "approved")
        self.assertEqual(pay(guard, "5.00", merchant="new.example.com")["status"], "pending_approval")

    def test_split_purchase_detection(self):
        guard, clock = make_guard()
        self.assertEqual(pay(guard, "30.00")["status"], "approved")
        second = pay(guard, "30.00")
        self.assertEqual(rules(second), ["split_purchase"])
        clock.advance(901)
        self.assertEqual(pay(guard, "30.00", merchant="b.vendor.com")["status"], "approved")

    def test_idempotency(self):
        guard, _ = make_guard()
        a = pay(guard, "10.00", idempotency_key="k1")
        b = pay(guard, "10.00", idempotency_key="k1")
        self.assertEqual(a["id"], b["id"])
        with self.assertRaises(Conflict):
            pay(guard, "11.00", idempotency_key="k1")
        self.assertEqual(guard.budget(AGENT)["agent"]["daily"]["committed"], "10.00")

    def test_agents_are_isolated(self):
        guard, _ = make_guard()
        view = pay(guard, "10.00")
        with self.assertRaises(NotFound):
            guard.status(view["id"], agent_id="other")
        with self.assertRaises(NotFound):
            guard.void(view["id"], "agent:other", agent_id="other")
        with self.assertRaises(Forbidden):
            pay(guard, agent="ghost")

    def test_input_validation(self):
        guard, _ = make_guard()
        for kwargs in ({"amount": 10.5}, {"amount": "1.001"}, {"merchant": "localhost"}, {"category": "a/b"}):
            with self.assertRaises(GuardError, msg=kwargs):
                pay(guard, **kwargs)

    def test_retry_loops_are_throttled_even_when_denied(self):
        guard, _ = make_guard(agent_changes={"max_transactions_per_hour": 3})
        for _ in range(3):
            self.assertEqual(pay(guard, category="gift_cards")["status"], "denied")
        self.assertIn("velocity", rules(pay(guard)))


class IdempotencyKeyTest(unittest.TestCase):
    def test_long_keys_are_refused_not_cut(self):
        guard, _ = make_guard()
        pay(guard, idempotency_key="k" * 128)
        with self.assertRaises(GuardError):
            pay(guard, idempotency_key="k" * 128 + "2")


class KillSwitchTest(unittest.TestCase):
    def test_freeze_revokes_and_blocks(self):
        guard, _ = make_guard()
        approved = pay(guard, "10.00")
        pending = pay(guard, "60.00")
        result = guard.freeze(AGENT, "incident", "admin:bob")
        self.assertEqual(set(result["revoked"]), {approved["id"], pending["id"]})
        with self.assertRaises(Conflict):
            guard.redeem(approved["mandate"], "api.vendor.com", "10.00", "USD")
        self.assertEqual(rules(pay(guard)), ["agent_frozen"])
        guard.unfreeze(AGENT, "admin:bob")
        self.assertEqual(pay(guard, "1.00")["status"], "approved")


class BudgetRaceTest(unittest.TestCase):
    def test_concurrent_requests_never_overspend(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "g.db")
            guard, _ = make_guard(store=Store(path))
            results = []

            def worker():
                results.append(pay(guard, "40.00", purpose="Parallel purchase from one of many agent threads"))

            threads = [threading.Thread(target=worker) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            # Approved and pending both hold budget: 3 x 40 fits in 150, a 4th never does.
            holding = [r for r in results if r["status"] in ("approved", "pending_approval")]
            self.assertEqual(len(holding), 3)
            self.assertEqual(len(results), 12)
            self.assertEqual(guard.budget(AGENT)["agent"]["daily"]["committed"], "120.00")
            guard.store.db.close()


class AuditTest(unittest.TestCase):
    def test_chain_detects_edits_and_deletions(self):
        guard, _ = make_guard()
        view = pay(guard, "10.00")
        guard.redeem(view["mandate"], "api.vendor.com", "10.00", "USD")
        pay(guard, category="gift_cards")
        self.assertEqual(guard.verify_audit()["entries"], 3)
        self.assertTrue(guard.verify_audit()["ok"])
        types = [e["type"] for e in guard.store.audit_entries(auth_id=view["id"])]
        self.assertEqual(types, ["payment.approved", "payment.captured"])

        guard.store.run("UPDATE audit SET actor='agent:someone-else' WHERE seq=2")
        self.assertEqual(guard.verify_audit(), {"ok": False, "entries": 1, "broken_at": 2})

        guard2, _ = make_guard()
        pay(guard2)
        pay(guard2)
        pay(guard2)
        guard2.store.run("DELETE FROM audit WHERE seq=2")
        self.assertEqual(guard2.verify_audit()["broken_at"], 3)

    def test_weak_secret_refused(self):
        from spendguard import PolicySet, SpendGuard
        from helpers import BASE_POLICY
        with self.assertRaises(ValueError):
            SpendGuard(Store(), PolicySet.from_dict(BASE_POLICY), "short")


if __name__ == "__main__":
    unittest.main()
