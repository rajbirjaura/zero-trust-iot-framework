from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable


@dataclass(slots=True, frozen=True)
class AccessRequest:
    device_id: str
    action: str
    resource: str
    context: dict[str, str]
    trust_score: float


@dataclass(slots=True)
class Rule:
    """Access rule for an action/resource pair with contextual validation."""

    name: str
    action: str
    resource: str
    min_trust_score: float = 0.0
    required_context: dict[str, str] = field(default_factory=dict)
    custom_validator: Callable[[AccessRequest], bool] | None = None

    def applies_to(self, request: AccessRequest) -> bool:
        if self.action != request.action:
            return False
        if self.resource != request.resource:
            return False
        if request.trust_score < self.min_trust_score:
            return False

        for key, value in self.required_context.items():
            if request.context.get(key) != value:
                return False

        if self.custom_validator is not None and not self.custom_validator(request):
            return False

        return True


@dataclass(slots=True)
class Policy:
    name: str
    rules: list[Rule]
    default_allow: bool = False


class PolicyEngine:
    def __init__(self, policies: Iterable[Policy] | None = None):
        self._policies = list(policies or [])

    def add_policy(self, policy: Policy) -> None:
        self._policies.append(policy)

    def evaluate(self, request: AccessRequest) -> tuple[bool, str]:
        matched_policy_default = False

        for policy in self._policies:
            any_rule_for_target = any(
                r.action == request.action and r.resource == request.resource for r in policy.rules
            )
            if any_rule_for_target:
                matched_policy_default = policy.default_allow

            for rule in policy.rules:
                if rule.applies_to(request):
                    return True, f"Allowed by rule '{rule.name}' in policy '{policy.name}'"

        if matched_policy_default:
            return True, "Allowed by policy default"
        return False, "Denied: no matching rule"
