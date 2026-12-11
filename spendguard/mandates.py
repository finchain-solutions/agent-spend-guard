"""Mandates: short-lived, single-use, signed permissions to pay.

An approved authorization yields a mandate token bound to one agent, one
merchant, a maximum amount, a currency and an expiry. The payment executor
(the service that holds the card or wallet, never the agent) redeems it once.
The agent can pass the token around, but cannot change a byte of it.

Format: base64url(JSON payload) "." base64url(HMAC-SHA256(secret, payload)).
"""
import base64
import hashlib
import hmac
import json


class MandateError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _key(secret) -> bytes:
    key = secret.encode() if isinstance(secret, str) else bytes(secret)
    if len(key) < 32:
        raise ValueError("Mandate secret must be at least 32 bytes")
    return key


def issue(secret, *, authorization_id, agent_id, merchant, currency, max_amount, expires_at, nonce) -> str:
    payload = json.dumps({
        "v": 1, "auth": authorization_id, "agent": agent_id, "merchant": merchant,
        "currency": currency, "max": int(max_amount), "exp": int(expires_at), "nonce": nonce,
    }, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(_key(secret), payload, hashlib.sha256).digest()
    return f"{_b64(payload)}.{_b64(signature)}"


def verify(secret, token: str, now: float) -> dict:
    """Return the payload if the signature is valid and not expired."""
    try:
        body, sig = str(token).split(".")
        payload = _unb64(body)
        signature = _unb64(sig)
    except (ValueError, TypeError):
        raise MandateError("Malformed mandate") from None
    expected = hmac.new(_key(secret), payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        raise MandateError("Invalid mandate signature")
    data = json.loads(payload)
    if data.get("v") != 1:
        raise MandateError("Unsupported mandate version")
    if now >= data["exp"]:
        raise MandateError("Mandate expired")
    return data
