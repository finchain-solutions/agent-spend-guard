"""HTTP API with three roles, each with its own key:

agent     POST /v1/payments, GET /v1/payments/{id}, POST /v1/payments/{id}/cancel, GET /v1/budget
executor  POST /v1/redeem
admin     GET /v1/approvals, POST /v1/approvals/{id}/approve|reject,
          POST /v1/agents/{id}/freeze|unfreeze, GET /v1/agents/{id}/budget,
          GET /v1/audit, GET /v1/audit/verify
public    GET /health

An agent key only ever acts as that agent; it cannot approve, redeem or read
other agents' payments. Run behind a TLS-terminating reverse proxy.
"""
import hmac
import json
import logging
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .guard import GuardError

log = logging.getLogger(__name__)
MAX_BODY = 32 * 1024


def resolve_key(keys: dict, presented: str):
    """keys: {secret: ("agent", agent_id) | ("executor", None) | ("admin", None)}."""
    found = None
    for secret, role in keys.items():
        if hmac.compare_digest(secret.encode(), presented.encode()):
            found = role  # keep looping: constant time over the key set
    return found


def build_handler(guard, keys: dict):
    class Handler(BaseHTTPRequestHandler):
        server_version = "spendguard/1.0"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _role(self):
            header = self.headers.get("Authorization", "")
            role = resolve_key(keys, header[7:]) if header.startswith("Bearer ") else None
            if role is None:
                self._send(401, {"error": "Missing or wrong API key"})
            return role

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            if not 0 <= length <= MAX_BODY:  # rfile.read(-1) would wait until the client disconnects
                return None
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                return None
            return body if isinstance(body, dict) else None

        def _dispatch(self, method):
            url = urlsplit(self.path)
            path = url.path.rstrip("/")
            if method == "GET" and path == "/health":
                return self._send(200, {"ok": True})
            role = self._role()
            if role is None:
                return None
            kind, who = role
            body = {}
            if method == "POST":
                body = self._body()
                if body is None:
                    return self._send(400, {"error": "Body must be a JSON object under 32 KB"})
            try:
                result = self._route(method, path, parse_qs(url.query), kind, who, body)
            except GuardError as exc:
                return self._send(exc.status, {"error": str(exc)})
            if result is None:
                return self._send(404, {"error": "Not found"})
            return self._send(*result)

        def _route(self, method, path, query, kind, who, body):
            g = guard
            if kind == "agent":
                if method == "POST" and path == "/v1/payments":
                    return 201, g.request_payment(who, body.get("amount"), body.get("currency"),
                                                  body.get("merchant"), body.get("category"),
                                                  body.get("purpose", ""), body.get("idempotency_key"))
                if m := re.fullmatch(r"/v1/payments/([\w-]+)", path):
                    return (200, g.status(m[1], agent_id=who)) if method == "GET" else None
                if method == "POST" and (m := re.fullmatch(r"/v1/payments/([\w-]+)/cancel", path)):
                    return 200, g.void(m[1], f"agent:{who}", agent_id=who)
                if method == "GET" and path == "/v1/budget":
                    return 200, g.budget(who)
                return None
            if kind == "executor":
                if method == "POST" and path == "/v1/redeem":
                    return 200, g.redeem(body.get("mandate", ""), body.get("merchant"), body.get("amount"),
                                         body.get("currency"), executor=str(body.get("executor", "executor"))[:64])
                return None
            # admin
            if method == "GET" and path == "/v1/approvals":
                return 200, {"pending": g.pending()}
            if method == "POST" and (m := re.fullmatch(r"/v1/approvals/([\w-]+)/(approve|reject)", path)):
                approver = str(body.get("approver") or "").strip()[:64]
                if not approver:
                    return 400, {"error": "approver is required"}
                if m[2] == "approve":
                    return 200, g.approve(m[1], approver)
                return 200, g.reject(m[1], approver, body.get("note", ""))
            if method == "POST" and (m := re.fullmatch(r"/v1/agents/([\w.-]+)/(freeze|unfreeze)", path)):
                actor = "admin:" + str(body.get("by") or "api")[:64]
                if m[2] == "freeze":
                    return 200, g.freeze(m[1], str(body.get("reason") or "frozen via API")[:500], actor)
                return 200, g.unfreeze(m[1], actor)
            if method == "GET" and (m := re.fullmatch(r"/v1/agents/([\w.-]+)/budget", path)):
                return 200, g.budget(m[1])
            if method == "GET" and path == "/v1/audit/verify":
                return 200, g.verify_audit()
            if method == "GET" and path == "/v1/audit":
                auth_id = (query.get("authorization_id") or [None])[0]
                return 200, {"entries": g.store.audit_entries(auth_id=auth_id, limit=500)}
            return None

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

    return Handler


def make_server(guard, host: str, port: int, keys: dict) -> ThreadingHTTPServer:
    for secret in keys:
        if len(secret) < 24:
            raise ValueError("Every API key must be at least 24 characters")
    if not any(role[0] == "admin" for role in keys.values()):
        raise ValueError("An admin key is required")
    return ThreadingHTTPServer((host, port), build_handler(guard, keys))
