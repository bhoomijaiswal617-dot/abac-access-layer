import pytest

from audit import read_log
from data_layer import SecureDataLayer
from scenarios import SCENARIOS
from seed import seed


@pytest.fixture(scope="module")
def layer(tmp_path_factory):
    db_path = tmp_path_factory.mktemp("db") / "analytics.db"
    seed(db_path)
    return SecureDataLayer(db_path=db_path)


@pytest.mark.parametrize("user, table, action, env, expected", SCENARIOS)
def test_scenarios(layer, user, table, action, env, expected):
    decision, _ = layer.query(user, table, action, env)
    assert decision.allowed is expected, decision.reason


def test_pii_is_masked_without_pii_access(layer):
    _, rows = layer.query("dave", "customers")
    assert rows[0]["email"] == "***"
    assert rows[0]["country"] == "IN"


def test_pii_is_visible_with_pii_access(layer):
    _, rows = layer.query("bob", "customers")
    assert rows[0]["email"] == "asha@example.com"


def test_denied_request_returns_no_rows(layer):
    decision, rows = layer.query("alice", "hr_salaries")
    assert not decision.allowed
    assert rows == []


def test_missing_attribute_fails_closed(layer):
    environment = {"hour": 10, "network": "corporate"}  # mfa_verified missing
    decision = layer.pdp.decide(layer.users["bob"], layer.catalog["hr_salaries"],
                                "read", environment)
    assert not decision.allowed


def test_every_decision_is_logged(layer):
    before = len(read_log(1000))
    layer.query("alice", "customers")
    entries = read_log(1000)
    assert len(entries) == before + 1
    assert entries[-1]["decision"] == "DENY"