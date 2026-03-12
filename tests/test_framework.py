from __future__ import annotations

import secrets

import pytest

from zt_iot.device import Device, DeviceRegistry
from zt_iot.policy import Policy, PolicyEngine, Rule
from zt_iot.security import SecurityOrchestrator
from zt_iot.trust import TrustMonitor


def build_orchestrator(min_trust: float = 60.0) -> tuple[SecurityOrchestrator, Device]:
    registry = DeviceRegistry()
    trust = TrustMonitor()

    dev = Device(
        device_id="sensor-1",
        device_type="sensor",
        firmware_version="2.0.1",
        location="line-a",
        secret_key=secrets.token_bytes(32),
    )
    registry.register(dev)

    policy_engine = PolicyEngine(
        [
            Policy(
                name="core-policy",
                rules=[
                    Rule(
                        name="publish-private-telemetry",
                        action="publish",
                        resource="telemetry",
                        min_trust_score=min_trust,
                        required_context={"network": "private"},
                    )
                ],
                default_allow=False,
            )
        ]
    )

    orchestrator = SecurityOrchestrator(
        registry=registry,
        policy_engine=policy_engine,
        trust_monitor=trust,
        token_signing_key=secrets.token_bytes(32),
    )
    return orchestrator, dev


def test_authentication_success_and_failure() -> None:
    orchestrator, dev = build_orchestrator()

    challenge = dev.issue_challenge()
    signature = dev.sign_challenge(challenge)
    assert orchestrator.authenticate(dev.device_id, challenge, signature)

    bad = "00" * 32
    assert not orchestrator.authenticate(dev.device_id, challenge, bad)


def test_authorization_and_token_verification() -> None:
    orchestrator, dev = build_orchestrator(min_trust=50.0)

    challenge = dev.issue_challenge()
    signature = dev.sign_challenge(challenge)
    assert orchestrator.authenticate(dev.device_id, challenge, signature)

    decision = orchestrator.authorize(
        dev.device_id,
        action="publish",
        resource="telemetry",
        context={"network": "private"},
    )

    assert decision.allowed
    assert decision.token

    payload = orchestrator.verify_token(decision.token)
    assert payload["sub"] == dev.device_id
    assert payload["act"] == "publish"
    assert payload["res"] == "telemetry"


def test_denied_with_low_trust() -> None:
    orchestrator, dev = build_orchestrator(min_trust=90.0)

    challenge = dev.issue_challenge()
    signature = dev.sign_challenge(challenge)
    assert orchestrator.authenticate(dev.device_id, challenge, signature)

    # decrease trust heavily
    orchestrator.trust_monitor.record(dev.device_id, "anomaly")

    decision = orchestrator.authorize(
        dev.device_id,
        action="publish",
        resource="telemetry",
        context={"network": "private"},
    )

    assert not decision.allowed
    assert "Denied" in decision.reason


def test_token_expiry() -> None:
    orchestrator, dev = build_orchestrator(min_trust=50.0)
    challenge = dev.issue_challenge()
    signature = dev.sign_challenge(challenge)
    assert orchestrator.authenticate(dev.device_id, challenge, signature)

    decision = orchestrator.authorize(
        dev.device_id,
        action="publish",
        resource="telemetry",
        context={"network": "private"},
        ttl_seconds=1,
    )

    assert decision.token is not None

    # force expiry by manipulating internal monitor timing not needed; wait-free by monkeypatching exp
    payload = orchestrator.verify_token(decision.token)
    payload["exp"] = 1
    tampered = orchestrator._issue_token(payload)  # noqa: SLF001 - test internal behavior

    with pytest.raises(ValueError, match="Token expired"):
        orchestrator.verify_token(tampered)


def test_registry_disable_blocks_auth() -> None:
    registry = DeviceRegistry()
    dev = Device(
        device_id="cam-1",
        device_type="camera",
        firmware_version="3.0.0",
        location="dock-1",
        secret_key=secrets.token_bytes(32),
    )
    registry.register(dev)

    challenge = dev.issue_challenge()
    signature = dev.sign_challenge(challenge)
    assert registry.authenticate(dev.device_id, challenge, signature)

    registry.disable(dev.device_id)
    challenge2 = dev.issue_challenge()
    signature2 = dev.sign_challenge(challenge2)
    assert not registry.authenticate(dev.device_id, challenge2, signature2)
