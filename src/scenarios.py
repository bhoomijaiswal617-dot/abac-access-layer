"""Sample requests: (user, table, action, environment overrides, expected_allowed)."""
SCENARIOS = [
    ("alice", "sales_orders", "read", {}, True),
    ("alice", "customers", "read", {}, False),            # clearance too low
    ("alice", "hr_salaries", "read", {}, False),
    ("dave", "customers", "read", {}, True),              # allowed, PII masked
    ("dave", "customers", "export", {}, False),           # no pii_access
    ("dave", "sales_orders", "export", {}, True),
    ("bob", "customers", "read", {}, True),
    ("bob", "hr_salaries", "read", {}, True),
    ("bob", "hr_salaries", "read", {"mfa_verified": False}, False),
    ("bob", "customers", "export", {"network": "public"}, False),
    ("carol", "globex_orders", "read", {}, True),
    ("carol", "globex_orders", "read", {"hour": 22}, False),  # outside business hours
    ("carol", "sales_orders", "read", {}, False),             # other tenant
]