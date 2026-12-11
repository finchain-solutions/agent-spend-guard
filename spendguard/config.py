"""Runtime config. Secrets come from environment variables named in the file."""
import json
import os
from dataclasses import dataclass, field

from .policy import PolicySet


class ConfigError(Exception):
    pass


@dataclass
class AppConfig:
    database: str
    policy: PolicySet
    mandate_secret: str
    api_host: str = "127.0.0.1"
    api_port: int = 8090
    keys: dict = field(default_factory=dict)  # secret -> (role, agent_id)


def _env(name: str, purpose: str) -> str:
    value = os.environ.get(name or "")
    if not value:
        raise ConfigError(f"Set environment variable {name} ({purpose})")
    return value


def load_config(path: str, need_keys: bool = True) -> AppConfig:
    base = os.path.dirname(os.path.abspath(path))
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    policy_path = os.path.join(base, raw.get("policy_file", "policy.json"))
    with open(policy_path, encoding="utf-8") as f:
        policy = PolicySet.from_dict(json.load(f))
    keys = {}
    if need_keys:
        k = raw.get("keys", {})
        keys[_env(k.get("admin_env"), "admin API key")] = ("admin", None)
        if k.get("executor_env"):
            keys[_env(k["executor_env"], "payment executor key")] = ("executor", None)
        for agent_id, env_name in k.get("agents", {}).items():
            if policy.agent(agent_id) is None:
                raise ConfigError(f"keys.agents.{agent_id}: agent not in policy")
            keys[_env(env_name, f"API key of agent {agent_id}")] = ("agent", agent_id)
        if len(keys) != 1 + bool(k.get("executor_env")) + len(k.get("agents", {})):
            raise ConfigError("Two roles share the same API key")
    api = raw.get("api", {})
    return AppConfig(
        database=os.path.join(base, raw.get("database", "spendguard.db")),
        policy=policy,
        mandate_secret=_env(raw.get("mandate_secret_env", "SPENDGUARD_MANDATE_SECRET"), "mandate signing secret"),
        api_host=api.get("host", "127.0.0.1"),
        api_port=int(api.get("port", 8090)),
        keys=keys,
    )
