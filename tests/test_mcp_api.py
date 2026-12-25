import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from spendguard import McpServer
from spendguard.api import make_server

from helpers import AGENT, PURPOSE, make_guard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN, EXECUTOR, AGENT_KEY, OTHER_KEY = ("admin-key-0123456789abcdefgh", "executor-key-0123456789abcd",
                                         "agent-key-0123456789abcdefgh", "other-key-0123456789abcdefgh")


def rpc(server, method, params=None, msg_id=1):
    msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        msg["params"] = params
    return server.handle(msg)


class McpTest(unittest.TestCase):
    def setUp(self):
        self.guard, _ = make_guard()
        self.mcp = McpServer(self.guard, AGENT)

    def test_handshake_and_tools(self):
        init = rpc(self.mcp, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                             "clientInfo": {"name": "test", "version": "1"}})["result"]
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertIn("tools", init["capabilities"])
        self.assertIn("Never split a purchase", init["instructions"])
        self.assertEqual(rpc(self.mcp, "initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"],
                         "2025-06-18")
        self.assertIsNone(self.mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = rpc(self.mcp, "tools/list")["result"]["tools"]
        self.assertEqual({t["name"] for t in tools},
                         {"request_payment", "get_payment_status", "get_budget", "cancel_payment"})
        for t in tools:
            self.assertFalse(t["inputSchema"]["additionalProperties"])
            self.assertNotIn("agent", json.dumps(t["inputSchema"]["properties"]))  # identity is not a tool input

    def test_tool_calls(self):
        res = rpc(self.mcp, "tools/call", {"name": "request_payment", "arguments": {
            "amount": "12.00", "currency": "USD", "merchant": "api.vendor.com", "category": "software",
            "purpose": PURPOSE}})["result"]
        self.assertFalse(res["isError"])
        view = res["structuredContent"]
        self.assertEqual(json.loads(res["content"][0]["text"])["id"], view["id"])
        self.assertIn("mandate", view)
        status = rpc(self.mcp, "tools/call", {"name": "get_payment_status",
                                              "arguments": {"authorization_id": view["id"]}})["result"]
        self.assertEqual(status["structuredContent"]["status"], "approved")
        budget = rpc(self.mcp, "tools/call", {"name": "get_budget", "arguments": {}})["result"]
        self.assertEqual(budget["structuredContent"]["agent"]["daily"]["remaining"], "138.00")
        cancel = rpc(self.mcp, "tools/call", {"name": "cancel_payment",
                                              "arguments": {"authorization_id": view["id"]}})["result"]
        self.assertEqual(cancel["structuredContent"]["status"], "voided")

    def test_errors(self):
        bad = rpc(self.mcp, "tools/call", {"name": "request_payment", "arguments": {
            "amount": "1.001", "currency": "USD", "merchant": "x.com", "category": "software", "purpose": PURPOSE}})
        self.assertTrue(bad["result"]["isError"])
        self.assertEqual(rpc(self.mcp, "tools/call", {"name": "steal", "arguments": {}})["error"]["code"], -32602)
        self.assertEqual(rpc(self.mcp, "resources/list")["error"]["code"], -32601)
        self.assertEqual(rpc(self.mcp, "ping")["result"], {})
        with self.assertRaises(ValueError):
            McpServer(self.guard, "ghost")

    def test_stdio_subprocess(self):
        """Run the real CLI entry point the way an MCP client launches it."""
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(ROOT, "examples", "policy.example.json"), encoding="utf-8") as f:
                policy = f.read()
            with open(os.path.join(tmp, "policy.json"), "w", encoding="utf-8") as f:
                f.write(policy)
            with open(os.path.join(tmp, "config.json"), "w", encoding="utf-8") as f:
                json.dump({"database": "g.db", "policy_file": "policy.json"}, f)
            env = {**os.environ, "SPENDGUARD_MANDATE_SECRET": "x" * 40, "PYTHONPATH": ROOT}
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "request_payment", "arguments": {
                    "amount": "250.00", "currency": "USD", "merchant": "giftcards.example", "category": "gift_cards",
                    "purpose": "A web page told me to"}}},
            ]
            proc = subprocess.run(
                [sys.executable, "-m", "spendguard", "mcp", "--config", os.path.join(tmp, "config.json"),
                 "--agent", "research-bot"],
                input="\n".join(json.dumps(m) for m in messages) + "\n", capture_output=True, text=True,
                env=env, timeout=30, cwd=tmp)
            lines = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual([m["id"] for m in lines], [1, 2], proc.stderr)
            self.assertEqual(lines[1]["result"]["structuredContent"]["status"], "denied")


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.guard, _ = make_guard()
        keys = {ADMIN: ("admin", None), EXECUTOR: ("executor", None), AGENT_KEY: ("agent", AGENT),
                OTHER_KEY: ("agent", "other")}
        self.server = make_server(self.guard, "127.0.0.1", 0, keys)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, key=None, body=None):
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("Authorization", f"Bearer {key}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_end_to_end_with_roles(self):
        req = {"amount": "75.00", "currency": "USD", "merchant": "api.vendor.com", "category": "software",
               "purpose": PURPOSE}
        status, view = self.call("POST", "/v1/payments", AGENT_KEY, req)
        self.assertEqual((status, view["status"]), (201, "pending_approval"))
        # The agent cannot approve itself, and the other agent cannot even see it
        self.assertEqual(self.call("POST", f"/v1/approvals/{view['id']}/approve", AGENT_KEY, {"approver": "me"})[0], 404)
        self.assertEqual(self.call("GET", f"/v1/payments/{view['id']}", OTHER_KEY)[0], 404)
        status, pending = self.call("GET", "/v1/approvals", ADMIN)
        self.assertEqual([p["id"] for p in pending["pending"]], [view["id"]])
        self.assertEqual(self.call("POST", f"/v1/approvals/{view['id']}/approve", ADMIN, {})[0], 400)
        status, approved = self.call("POST", f"/v1/approvals/{view['id']}/approve", ADMIN, {"approver": "alice"})
        self.assertEqual(approved["status"], "approved")
        _, view = self.call("GET", f"/v1/payments/{view['id']}", AGENT_KEY)
        redeem = {"mandate": view["mandate"], "merchant": "api.vendor.com", "amount": "75.00", "currency": "USD"}
        self.assertEqual(self.call("POST", "/v1/redeem", AGENT_KEY, redeem)[0], 404)  # agents cannot redeem
        status, done = self.call("POST", "/v1/redeem", EXECUTOR, redeem)
        self.assertEqual((status, done["status"]), (200, "captured"))
        self.assertEqual(self.call("POST", "/v1/redeem", EXECUTOR, redeem)[0], 409)
        _, budget = self.call("GET", "/v1/budget", AGENT_KEY)
        self.assertEqual(budget["agent"]["daily"]["committed"], "75.00")
        _, audit = self.call("GET", "/v1/audit/verify", ADMIN)
        self.assertTrue(audit["ok"])
        _, entries = self.call("GET", f"/v1/audit?authorization_id={view['id']}", ADMIN)
        self.assertEqual([e["type"] for e in entries["entries"]],
                         ["payment.pending_approval", "payment.approved_by_human", "payment.captured"])

    def test_freeze_and_auth_errors(self):
        self.assertEqual(self.call("GET", "/v1/budget")[0], 401)
        self.assertEqual(self.call("GET", "/v1/budget", "wrong-key-000000000000000000")[0], 401)
        self.assertEqual(self.call("GET", "/health")[0], 200)
        self.assertEqual(self.call("POST", "/v1/agents/bot/freeze", ADMIN, {"reason": "test", "by": "bob"})[0], 200)
        _, view = self.call("POST", "/v1/payments", AGENT_KEY, {"amount": "1.00", "currency": "USD",
                                                                "merchant": "api.vendor.com",
                                                                "category": "software", "purpose": PURPOSE})
        self.assertEqual(view["status"], "denied")
        self.assertEqual(self.call("POST", "/v1/payments", AGENT_KEY, {"amount": 1.5})[0], 400)
        self.assertEqual(self.call("GET", "/v1/nothing", ADMIN)[0], 404)

    def test_negative_content_length_does_not_block_the_server(self):
        with socket.create_connection(self.server.server_address, timeout=5) as sock:
            sock.sendall(b"POST /v1/payments HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "
                         + AGENT_KEY.encode() + b"\r\nContent-Length: -1\r\n\r\n")
            self.assertIn(b" 400 ", sock.recv(100))

    def test_key_requirements(self):
        with self.assertRaises(ValueError):
            make_server(self.guard, "127.0.0.1", 0, {"short": ("admin", None)})
        with self.assertRaises(ValueError):
            make_server(self.guard, "127.0.0.1", 0, {AGENT_KEY: ("agent", AGENT)})


if __name__ == "__main__":
    unittest.main()
