from __future__ import annotations

import secrets

from .device import Device, DeviceRegistry
from .policy import Policy, PolicyEngine, Rule
from .security import SecurityOrchestrator
from .trust import TrustMonitor


def main() -> None:
    registry = DeviceRegistry()
    trust = TrustMonitor()

    thermostat = Device(
        device_id="thermo-001",
        device_type="thermostat",
        firmware_version="1.4.2",
        location="factory-floor-a",
        secret_key=secrets.token_bytes(32),
    )
    registry.register(thermostat)

    policy_engine = PolicyEngine(
        [
            Policy(
                name="factory-telemetry",
                rules=[
                    Rule(
                        name="telemetry-upload",
                        action="publish",
                        resource="telemetry",
                        min_trust_score=60,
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

    challenge = thermostat.issue_challenge()
    signature = thermostat.sign_challenge(challenge)

    if not orchestrator.authenticate(thermostat.device_id, challenge, signature):
        raise SystemExit("Authentication failed")

    decision = orchestrator.authorize(
        thermostat.device_id,
        action="publish",
        resource="telemetry",
        context={"network": "private"},
    )

    print("Allowed:", decision.allowed)
    print("Reason:", decision.reason)
    print("Trust score:", decision.trust_score)
    print("Token:", decision.token)


if __name__ == "__main__":
    main()
