"""Command line: spendguard demo | serve | mcp | audit-verify | keygen."""
import argparse
import json
import logging
import secrets
import sys

from .config import ConfigError, load_config
from .guard import SpendGuard
from .policy import PolicyError
from .store import Store


def _guard(config_path: str, need_keys: bool):
    cfg = load_config(config_path, need_keys=need_keys)
    return cfg, SpendGuard(Store(cfg.database), cfg.policy, cfg.mandate_secret)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="spendguard", description="Spending limits for AI agents")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="scripted walk-through, no network")
    p = sub.add_parser("serve", help="run the HTTP API")
    p.add_argument("--config", required=True)
    p = sub.add_parser("mcp", help="run the stdio MCP server for one agent")
    p.add_argument("--config", required=True)
    p.add_argument("--agent", required=True)
    p = sub.add_parser("audit-verify", help="check the audit hash chain")
    p.add_argument("--config", required=True)
    sub.add_parser("keygen", help="print fresh random secrets for the environment variables")
    args = parser.parse_args(argv)

    if args.command == "demo":
        from .demo import run
        run()
        return 0
    if args.command == "keygen":
        for name in ("SPENDGUARD_MANDATE_SECRET", "SPENDGUARD_ADMIN_KEY", "SPENDGUARD_EXECUTOR_KEY"):
            print(f"{name}={secrets.token_urlsafe(32)}")
        return 0
    try:
        if args.command == "serve":
            from .api import make_server
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
            cfg, guard = _guard(args.config, need_keys=True)
            server = make_server(guard, cfg.api_host, cfg.api_port, cfg.keys)
            logging.info("SpendGuard API on http://%s:%s, %d agent(s)", cfg.api_host, cfg.api_port,
                         len(cfg.policy.agents))
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                server.shutdown()
            return 0
        if args.command == "mcp":
            # stdout belongs to the MCP protocol; logs go to stderr.
            logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
            from .mcp_server import McpServer
            _, guard = _guard(args.config, need_keys=False)
            McpServer(guard, args.agent).serve()
            return 0
        _, guard = _guard(args.config, need_keys=False)
        result = guard.verify_audit()
        print(json.dumps(result))
        return 0 if result["ok"] else 1
    except (ConfigError, PolicyError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
