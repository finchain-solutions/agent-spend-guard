import copy
import unittest

from spendguard import APPROVED, DENIED, PENDING_APPROVAL, PaymentRequest, PolicyError, PolicySet, Usage
from spendguard import decide, evaluate
from spendguard.money import fmt, to_minor
from spendguard.policy import merchant_matches, normalize_category, normalize_merchant

from helpers import AGENT, BASE_POLICY, PURPOSE

NOON = 1_765_454_400.0  # 12:00 UTC


def policy(**agent_changes):
    data = copy.deepcopy(BASE_POLICY)
    data["agents"][AGENT].update(agent_changes)
    return PolicySet.from_dict(data)


def check(p, amount="10.00", merchant="api.vendor.com", category="software", purpose=PURPOSE,
          usage=None, now=NOON, frozen=False, currency="USD"):
    req = PaymentRequest(AGENT, to_minor(amount, currency), currency, merchant, category, purpose)
    findings = evaluate(p, p.agent(AGENT), req, usage or Usage(merchant_seen_before=True), now, frozen)
    return decide(findings), [f.rule for f in findings]


class MoneyAndNormalizationTest(unittest.TestCase):
    def test_money(self):
        self.assertEqual(to_minor("19.99", "usd"), 1999)
        self.assertEqual(to_minor("5", "JPY"), 5)
        self.assertEqual(fmt(1999, "USD"), "19.99 USD")
        for bad in ("1.001", "abc", "NaN", "Infinity"):
            with self.assertRaises(ValueError):
                to_minor(bad, "USD")
        with self.assertRaises(TypeError):
            to_minor(19.99, "USD")

    def test_merchants(self):
        self.assertEqual(normalize_merchant("https://www.Shop.Example.com:443/cart?x=1"), "shop.example.com")
        self.assertEqual(normalize_merchant("user@pay.example.com/x"), "pay.example.com")
        for bad in ("", "localhost", "not a domain", "javascript:alert(1)", "10.0.0.1"):
            with self.assertRaises(ValueError, msg=bad):
                normalize_merchant(bad)
        self.assertTrue(merchant_matches("api.vendor.com", {"vendor.com"}))
        self.assertFalse(merchant_matches("evilvendor.com", {"vendor.com"}))

    def test_categories(self):
        self.assertEqual(normalize_category(" Gift Cards "), "gift_cards")
        with self.assertRaises(ValueError):
            normalize_category("gift/cards")


class PolicyValidationTest(unittest.TestCase):
    def test_typos_are_errors(self):
        data = copy.deepcopy(BASE_POLICY)
        data["agents"][AGENT]["daily_limt"] = "1.00"
        with self.assertRaisesRegex(PolicyError, "daily_limt"):
            PolicySet.from_dict(data)

    def test_other_validation(self):
        cases = [
            lambda d: d["agents"][AGENT].update(team="nope"),
            lambda d: d["agents"][AGENT].update(allowed_hours_utc=[9, 9]),
            lambda d: d["agents"][AGENT].update(daily_limit="-5"),
            lambda d: d["agents"][AGENT].update(mandate_ttl_seconds=5),
            lambda d: d.update(currency="dollars!"),
            lambda d: d.update(agents={}),
            lambda d: d["agents"].update({"bad id!": {}}),
        ]
        for mutate in cases:
            data = copy.deepcopy(BASE_POLICY)
            mutate(data)
            with self.assertRaises(PolicyError):
                PolicySet.from_dict(data)


class RulesTest(unittest.TestCase):
    def test_happy_path(self):
        self.assertEqual(check(policy()), (APPROVED, []))

    def test_hard_denials(self):
        p = policy(allowed_merchants=["vendor.com"], blocked_merchants=["bad.vendor.com"])
        self.assertEqual(check(p, category="gift_cards")[1], ["blocked_category"])
        self.assertEqual(check(p, category="travel")[1], ["category_not_allowed"])
        self.assertEqual(check(p, merchant="other.com")[1], ["merchant_not_allowed"])
        self.assertEqual(check(p, merchant="bad.vendor.com")[1], ["blocked_merchant"])
        self.assertEqual(check(p, purpose="stuff")[1], ["purpose_required"])
        self.assertEqual(check(p, frozen=True), (DENIED, ["agent_frozen"]))
        self.assertEqual(check(p, currency="EUR"), (DENIED, ["currency"]))
        self.assertEqual(check(p, amount="0"), (DENIED, ["amount"]))

    def test_amount_limits_and_budgets(self):
        p = policy()
        self.assertIn("per_transaction_limit", check(p, amount="100.01")[1])
        self.assertEqual(check(p, amount="40.00", usage=Usage(agent_day=11001, merchant_seen_before=True)),
                         (DENIED, ["agent_daily_budget"]))
        self.assertEqual(check(p, amount="40.00", usage=Usage(agent_day=11000, merchant_seen_before=True)),
                         (APPROVED, []))
        self.assertIn("team_daily_budget", check(p, usage=Usage(team_day=29500, merchant_seen_before=True))[1])
        self.assertIn("org_monthly_budget", check(p, usage=Usage(org_month=499500, merchant_seen_before=True))[1])
        self.assertIn("agent_monthly_budget",
                      check(p, usage=Usage(agent_month=99500, merchant_seen_before=True))[1])

    def test_velocity_and_hours(self):
        p = policy(max_transactions_per_hour=3, allowed_hours_utc=[9, 17])
        self.assertIn("velocity", check(p, usage=Usage(transactions_last_hour=3, merchant_seen_before=True))[1])
        self.assertEqual(check(p, now=NOON - 4 * 3600)[1], ["outside_hours"])  # 08:00
        night = policy(allowed_hours_utc=[22, 6])  # wraps midnight
        self.assertEqual(check(night, now=NOON - 12 * 3600)[0], APPROVED)  # 00:00
        self.assertEqual(check(night)[1], ["outside_hours"])

    def test_reviews(self):
        p = policy(new_merchant_approval=True)
        self.assertEqual(check(p, amount="50.01"), (PENDING_APPROVAL, ["approval_threshold"]))
        self.assertEqual(check(p, amount="30.00", usage=Usage(same_merchant_recent=2500, merchant_seen_before=True)),
                         (PENDING_APPROVAL, ["split_purchase"]))
        self.assertEqual(check(p, usage=Usage()), (PENDING_APPROVAL, ["new_merchant"]))

    def test_deny_wins_over_review(self):
        self.assertEqual(check(policy(), amount="120.00")[0], DENIED)


if __name__ == "__main__":
    unittest.main()
