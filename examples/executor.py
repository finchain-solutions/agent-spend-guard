"""A payment executor: the only component that can actually move money.

It receives a mandate from the agent, redeems it with SpendGuard (which checks
signature, expiry, merchant, amount and single use), and only then charges the
card or wallet. Replace charge() with your PSP or wallet call.

    SPENDGUARD_EXECUTOR_KEY=... python examples/executor.py <mandate> <merchant> <amount> <currency>
"""
import json
import os
import sys
import urllib.error
import urllib.request

GUARD_URL = os.environ.get("SPENDGUARD_URL", "http://127.0.0.1:8090")


def redeem(mandate: str, merchant: str, amount: str, currency: str) -> dict:
    body = json.dumps({"mandate": mandate, "merchant": merchant, "amount": amount,
                       "currency": currency, "executor": "example-executor"}).encode()
    req = urllib.request.Request(f"{GUARD_URL}/v1/redeem", data=body, method="POST", headers={
        "Authorization": f"Bearer {os.environ['SPENDGUARD_EXECUTOR_KEY']}",
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"Refused ({exc.code}): {json.loads(exc.read()).get('error')}")


def charge(merchant: str, amount: str, currency: str, reference: str) -> None:
    # Call Stripe, Adyen, a virtual card issuer or a stablecoin wallet here.
    # Use `reference` as the PSP idempotency key so a retry never charges twice.
    print(f"charged {amount} {currency} at {merchant} (ref {reference})")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    mandate, merchant, amount, currency = sys.argv[1:]
    result = redeem(mandate, merchant, amount, currency)  # redeem first: it is the single-use check
    charge(merchant, amount, currency, reference=result["id"])
