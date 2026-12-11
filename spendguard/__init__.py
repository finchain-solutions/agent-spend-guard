"""spendguard: spending limits, human approval and single-use mandates for AI agents."""
from .guard import Conflict, Forbidden, GuardError, NotFound, SpendGuard
from .mcp_server import McpServer
from .policy import PolicyError, PolicySet
from .rules import APPROVED, DENIED, PENDING_APPROVAL, PaymentRequest, Usage, decide, evaluate
from .store import Store

__version__ = "0.1.0"

__all__ = [
    "APPROVED", "DENIED", "PENDING_APPROVAL", "Conflict", "Forbidden", "GuardError", "McpServer",
    "NotFound", "PaymentRequest", "PolicyError", "PolicySet", "SpendGuard", "Store", "Usage",
    "decide", "evaluate",
]
