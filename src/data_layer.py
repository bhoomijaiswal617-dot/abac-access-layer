"""Policy Enforcement Point (PEP): asks the PDP first, then serves the data."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from audit import log_decision
from pdp import PolicyDecisionPoint

MASK = "***"
DEFAULT_ENVIRONMENT = {"hour": 10, "network": "corporate", "mfa_verified": True}


class SecureDataLayer:
    def __init__(self, db_path="data/analytics.db", users_file="config/users.json",
                 catalog_file="config/resources.json", pdp=None):
        if not Path(db_path).exists():
            raise FileNotFoundError("database not found, run: python src/seed.py")
        self.db_path = db_path
        self.users = json.loads(Path(users_file).read_text())
        self.catalog = json.loads(Path(catalog_file).read_text())
        self.pdp = pdp or PolicyDecisionPoint()

    def query(self, user_id, table, action="read", environment=None, limit=5):
        if user_id not in self.users:
            raise ValueError(f"unknown user '{user_id}'")
        if table not in self.catalog:  # only catalogued tables, so no SQL injection
            raise ValueError(f"unknown table '{table}'")

        subject = {"user_id": user_id, **self.users[user_id]}
        resource = {"name": table, **self.catalog[table]}
        env = {**DEFAULT_ENVIRONMENT, **(environment or {})}

        decision = self.pdp.decide(subject, resource, action, env)
        rows, masked = [], []
        if decision.allowed:
            rows = self._fetch(table, limit)
            if "mask_pii_columns" in decision.obligations:
                masked = resource["pii_columns"]
                rows = [{k: MASK if k in masked else v for k, v in row.items()}
                        for row in rows]

        log_decision(subject, table, action, env, decision,
                     {"rows_returned": len(rows), "masked_columns": masked})
        return decision, rows

    def _fetch(self, table, limit):
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(f"SELECT * FROM {table} LIMIT ?", (limit,))
            return [dict(row) for row in cursor.fetchall()]