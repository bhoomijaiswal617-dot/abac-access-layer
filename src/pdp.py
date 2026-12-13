"""Policy Decision Point (PDP): decides allow or deny from request attributes."""
import json
import operator
from dataclasses import dataclass, field
from pathlib import Path

OPERATORS = {
    "eq": operator.eq,
    "neq": operator.ne,
    "gte": operator.ge,
    "lte": operator.le,
    "in": lambda value, allowed: value in allowed,
    "not_in": lambda value, blocked: value not in blocked,
    "between": lambda value, bounds: bounds[0] <= value <= bounds[1],
    "not_between": lambda value, bounds: not bounds[0] <= value <= bounds[1],
}


class MissingAttribute(Exception):
    """A policy refers to an attribute that the request does not carry."""


@dataclass
class Decision:
    allowed: bool
    reason: str
    matched_policies: list = field(default_factory=list)
    obligations: list = field(default_factory=list)


def resolve(path, context):
    """Turn a path like 'subject.tenant' into the value stored in the request."""
    value = context
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            raise MissingAttribute(path)
        value = value[part]
    return value


class PolicyDecisionPoint:
    def __init__(self, policy_file="policies/policies.json"):
        config = json.loads(Path(policy_file).read_text())
        self.policies = config["policies"]
        self.obligations = config.get("obligations", [])

    def decide(self, subject, resource, action, environment):
        context = {"subject": subject, "resource": resource, "environment": environment}
        matched = [p for p in self.policies
                   if action in p["actions"] and self._applies(p, context)]
        denies = [p["id"] for p in matched if p["effect"] == "deny"]
        permits = [p["id"] for p in matched if p["effect"] == "permit"]

        # Deny overrides permit, and no matching permit means deny (default deny).
        if denies:
            return Decision(False, f"denied by {', '.join(denies)}", denies)
        if not permits:
            return Decision(False, "no policy permits this request (default deny)")

        obligations = [o["do"] for o in self.obligations
                       if self._conditions_hold(o["conditions"], context, on_missing=True)]
        return Decision(True, f"permitted by {', '.join(permits)}", permits, obligations)

    def _applies(self, policy, context):
        # If a deny policy cannot be evaluated, treat it as matching (fail closed).
        return self._conditions_hold(policy["conditions"], context,
                                     on_missing=policy["effect"] == "deny")

    def _conditions_hold(self, conditions, context, on_missing):
        try:
            return all(self._check(condition, context) for condition in conditions)
        except MissingAttribute:
            return on_missing

    @staticmethod
    def _check(condition, context):
        actual = resolve(condition["attr"], context)
        expected = condition["value"]
        if isinstance(expected, str) and expected.startswith("$"):
            expected = resolve(expected[1:], context)
        return OPERATORS[condition["op"]](actual, expected)