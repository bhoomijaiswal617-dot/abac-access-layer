"""Audit trail: one JSON line per access decision."""
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path(os.environ.get("AUDIT_LOG", "logs/audit.log"))


def _get_logger():
    logger = logging.getLogger("audit")
    if not logger.handlers:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(LOG_FILE)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_decision(subject, resource_name, action, environment, decision, details=None):
    entry = {
        "request_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": subject["user_id"],
        "tenant": subject["tenant"],
        "resource": resource_name,
        "action": action,
        "environment": environment,
        "decision": "ALLOW" if decision.allowed else "DENY",
        "reason": decision.reason,
        "policies": decision.matched_policies,
        "obligations": decision.obligations,
        **(details or {}),
    }
    _get_logger().info(json.dumps(entry))
    return entry


def read_log(last=10):
    if not LOG_FILE.exists():
        return []
    return [json.loads(line) for line in LOG_FILE.read_text().splitlines()[-last:]]