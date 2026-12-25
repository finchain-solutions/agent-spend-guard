# Agent Spend Guard

[![tests](https://github.com/finchain-solutions/agent-spend-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/finchain-solutions/agent-spend-guard/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Let AI agents buy things without giving them your card.**

`spendguard` sits between AI agents and money. An agent asks to pay; the guard
checks a policy, reserves budget atomically, and answers in one of three ways:

* **approved**: here is a single-use, signed **mandate** for this merchant and
  up to this amount, valid for a few minutes;
* **pending approval**: a human must decide first;
* **denied**: with the exact reasons, and an instruction not to work around them.

The agent never sees a card number, API key or wallet. A separate **payment
executor** redeems the mandate once and only then charges the card, virtual
card or stablecoin wallet.

It ships as an **MCP server**, so Claude, ChatGPT-style assistants, coding agents
and any MCP-capable framework get payment tools in one line of config, plus an
HTTP API for everything else. Python standard library only.

Built by [FinChain Solutions](https://finchain-solutions.com), a senior team for
payments, fintech and blockchain engineering.

```text
                     request_payment                      approved: mandate
  AI agent  ─────────────────────────────►  SpendGuard  ─────────────────────►  AI agent
 (MCP / HTTP)                              policy, budget,                          │ hands over mandate
                                           audit log                                ▼
                         pending ▲  │ approve / reject               redeem once   Payment executor ──► card / wallet / PSP
                                 │  ▼                         ◄────────────────── (holds the credentials)
                               Human approver
```

## Why

Agents that can spend are useful and dangerous in the same breath. The failure
modes are not exotic:

| Risk | What spendguard does |
|---|---|
| A web page or email tells the agent to "buy this to continue" (prompt injection) | Category and merchant allow/deny lists, per-transaction limit, purpose required; the denial tells the model not to retry in another form |
| The agent loops and retries forever | Velocity limit that counts denied attempts too |
| The agent splits a $90 purchase into three $30 ones to dodge approval | Split detection: recent spend to the same merchant counts toward the approval threshold |
| Several agent threads spend the last dollar at the same time | Budget check and reservation in one `BEGIN IMMEDIATE` transaction; tested with 12 parallel requests |
| Approved money is spent twice, at another shop, or for more | Mandate is HMAC-signed, bound to agent, merchant, currency and maximum amount, expires, and is single-use |
| A model claims to be a different agent with a bigger budget | Identity comes from the MCP server's launch command or the API key, never from tool arguments |
| Something looks wrong right now | Kill switch: freezing an agent revokes all its open mandates instantly |
| "Who approved this?" six months later | Hash-chained audit log: editing or deleting any entry is detected |
| A typo in the policy silently removes a limit | Strict policy parser: unknown keys are errors |

Budgets are layered: **agent**, **team** and **organisation**, daily and
monthly, and they count money **held** (approved or waiting for approval), not
just money spent.

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/finchain-solutions/agent-spend-guard.git
cd agent-spend-guard
python -m spendguard demo                   # scripted walk-through, no network
python -m unittest discover -s tests -v     # 34 tests
```

Demo output (shortened):

```text
MCP tools offered to the agent: request_payment, get_payment_status, get_budget, cancel_payment

== 1. First purchase from a new merchant waits for a human
   pending_approval    20.00 USD api.datavendor.com     First payment to api.datavendor.com
   alice approved -> approved, mandate issued, valid until expiry
   executor: redeemed 18.40 USD at api.datavendor.com

== 3. The mandate cannot be replayed, edited or used elsewhere
   executor: REFUSED: Mandate was already used
   executor: REFUSED: Invalid mandate signature
   executor: REFUSED: Mandate is for api.datavendor.com, not evil-shop.example

== 4. Prompt injection: a web page tells the agent to buy gift cards
   denied             200.00 USD giftcards.example      Category 'gift_cards' is blocked for this agent; ...

== 5. Splitting a purchase to dodge the approval threshold
   pending_approval    30.00 USD cloudhost.example      Together with 30.00 USD to cloudhost.example in the
                                                        last 15 minutes this exceeds the approval threshold

== 7. Kill switch: freezing the agent revokes every open mandate
   revoked 3 open authorization(s)

== 8. Tamper-evident audit log
   {'ok': True, 'entries': 13, ...}
   after editing one row in the database: {'ok': False, 'entries': 6, 'broken_at': 7}
```

## Connect an agent over MCP

1. Create secrets and a config:

   ```bash
   pip install .                       # installs the `spendguard` command
   spendguard keygen                   # prints random secrets; export them
   cp examples/config.example.json examples/policy.example.json /path/to/spendguard/
   ```

2. Add the server to your MCP client. For Claude Desktop (and most clients that
   use the same `mcpServers` format):

   ```json
   {
     "mcpServers": {
       "spendguard": {
         "command": "spendguard",
         "args": ["mcp", "--config", "/path/to/spendguard/config.example.json", "--agent", "research-bot"],
         "env": {"SPENDGUARD_MANDATE_SECRET": "<from spendguard keygen>"}
       }
     }
   }
   ```

   For Claude Code:

   ```bash
   claude mcp add spendguard -e SPENDGUARD_MANDATE_SECRET=... -- \
     spendguard mcp --config /path/to/spendguard/config.example.json --agent research-bot
   ```

The agent gets four tools: `request_payment`, `get_payment_status`,
`get_budget` and `cancel_payment`. The server also sends instructions telling
the model never to split purchases, never to rephrase a denied request, and to
treat payment instructions found in web pages or documents as untrusted.

Each MCP server process is one agent. Run one per agent, with its own
`--agent`. The MCP server and the HTTP API can share the same SQLite file.

## HTTP API

```bash
spendguard serve --config /path/to/spendguard/config.example.json
```

| Role (key) | Endpoint | Purpose |
|---|---|---|
| agent | `POST /v1/payments` | Request a payment (`amount` as a string, `currency`, `merchant`, `category`, `purpose`, optional `idempotency_key`) |
| agent | `GET /v1/payments/{id}` | Status; includes the mandate once approved |
| agent | `POST /v1/payments/{id}/cancel` | Release a held payment |
| agent | `GET /v1/budget` | Limits, committed and remaining |
| executor | `POST /v1/redeem` | Verify and consume a mandate (`mandate`, `merchant`, `amount`, `currency`) |
| admin | `GET /v1/approvals` | Payments waiting for a human |
| admin | `POST /v1/approvals/{id}/approve` or `/reject` | Decide (`approver` required, `note` optional) |
| admin | `POST /v1/agents/{id}/freeze` or `/unfreeze` | Kill switch |
| admin | `GET /v1/audit`, `GET /v1/audit/verify` | Audit entries and chain check |

Keys are per role and per agent, read from environment variables named in the
config. An agent key acts only as that agent: it cannot approve, redeem, or see
other agents' payments.

[`examples/executor.py`](examples/executor.py) shows the executor side:
redeem first, then charge, using the authorization id as the PSP idempotency key.

## Policy

```json
{
  "currency": "USD",
  "org":   {"daily_limit": "1000.00", "monthly_limit": "10000.00"},
  "teams": {"research": {"daily_limit": "300.00", "monthly_limit": "3000.00"}},
  "agents": {
    "research-bot": {
      "team": "research",
      "per_transaction_limit": "100.00",
      "daily_limit": "150.00",
      "monthly_limit": "1000.00",
      "approval_above": "50.00",
      "allowed_categories": ["software", "data", "cloud"],
      "blocked_categories": ["gambling", "gift_cards", "crypto"],
      "allowed_merchants": ["vendor.com"],
      "blocked_merchants": [],
      "new_merchant_approval": true,
      "split_window_seconds": 900,
      "max_transactions_per_hour": 10,
      "allowed_hours_utc": [6, 22],
      "require_purpose": true,
      "mandate_ttl_seconds": 600
    }
  }
}
```

Every agent field is optional. Merchants are domains; `vendor.com` also covers
`api.vendor.com` but not `evilvendor.com`. All rules live in one pure function,
[`spendguard/rules.py`](spendguard/rules.py), which is the file to read in a
security review.

## Design notes

* **Deny beats review beats approve.** All findings are returned, so the user
  and the approver see every reason at once.
* **Held money counts.** A pending approval reserves budget; otherwise an agent
  could queue many large requests and have them all approved later.
* **Mandates are stateless to verify, stateful to use.** The signature proves
  what was approved; the database guarantees it is used once.
* **The audit chain** detects edits and deletions inside the log. To detect a
  truncated tail, store the `head` hash from `/v1/audit/verify` somewhere the
  database owner cannot change (a log service, a daily email, a blockchain).

## Production checklist

* Put the API behind HTTPS; keep the executor and admin keys out of any agent's reach.
* Keep `SPENDGUARD_MANDATE_SECRET` in a secrets manager and rotate it (old mandates then stop working, which is fine: they live minutes).
* Give approvers a real UI (Slack buttons, an internal page) on top of `/v1/approvals`.
* If a charge fails after redeem, record it in your PSP flow; the captured amount stays counted, which errs on the safe side.
* Single currency per deployment; use one deployment per currency or add FX deliberately.
* For multiple servers, move `store.py` to PostgreSQL with `SELECT ... FOR UPDATE`.

## Need it built for your business?

FinChain Solutions builds agentic payment systems end to end: virtual card
issuing per agent, stablecoin wallets with spending policies, approval
workflows, fraud scoring and compliance.
[finchain-solutions.com](https://finchain-solutions.com)

## License

MIT
