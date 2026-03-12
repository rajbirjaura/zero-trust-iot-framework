from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from base64 import urlsafe_b64encode, urlsafe_b64decode

from .device import DeviceRegistry
from .policy import AccessRequest, PolicyEngine
from .trust import TrustMonitor


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True, frozen=True)
class Decision:
    allowed: bool
    reason: str
    trust_score: float
    token: str | None = None


class SecurityOrchestrator:
    """Central orchestration for authenticate -> evaluate policy -> issue short-lived token."""

    def __init__(
        self,
        registry: DeviceRegistry,
        policy_engine: PolicyEngine,
        trust_monitor: TrustMonitor,
        token_signing_key: bytes,
    ) -> None:
        self.registry = registry
        self.policy_engine = policy_engine
        self.trust_monitor = trust_monitor
        self._token_signing_key = token_signing_key

    def authenticate(self, device_id: str, challenge: str, signature_hex: str) -> bool:
        ok = self.registry.authenticate(device_id, challenge, signature_hex)
        self.trust_monitor.record(device_id, "auth_success" if ok else "auth_failure")
        return ok

    def authorize(
        self,
        device_id: str,
        action: str,
        resource: str,
        context: dict[str, str] | None = None,
        ttl_seconds: int = 120,
    ) -> Decision:
        ctx = context or {}
        trust_score = self.trust_monitor.trust_score(device_id)
        request = AccessRequest(
            device_id=device_id,
            action=action,
            resource=resource,
            context=ctx,
            trust_score=trust_score,
        )
        allowed, reason = self.policy_engine.evaluate(request)
        self.trust_monitor.record(device_id, "policy_allow" if allowed else "policy_deny")

        if not allowed:
            return Decision(allowed=False, reason=reason, trust_score=trust_score)

        token = self._issue_token(
            {
                "sub": device_id,
                "act": action,
                "res": resource,
                "ctx": ctx,
                "trust": round(trust_score, 2),
                "iat": int(_utc_now().timestamp()),
                "exp": int((_utc_now() + timedelta(seconds=ttl_seconds)).timestamp()),
            }
        )
        return Decision(allowed=True, reason=reason, trust_score=trust_score, token=token)

    def verify_token(self, token: str) -> dict:
        payload_b64, sig_b64 = token.split(".")
        expected_sig = self._sign(payload_b64.encode("ascii"))
        provided_sig = urlsafe_b64decode(sig_b64.encode("ascii"))
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise ValueError("Invalid token signature")

        payload_raw = urlsafe_b64decode(payload_b64.encode("ascii"))
        payload = json.loads(payload_raw.decode("utf-8"))
        if int(payload["exp"]) < int(_utc_now().timestamp()):
            raise ValueError("Token expired")
        return payload

    def _issue_token(self, payload: dict) -> str:
        payload_raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = urlsafe_b64encode(payload_raw).decode("ascii")
        sig = self._sign(payload_b64.encode("ascii"))
        sig_b64 = urlsafe_b64encode(sig).decode("ascii")
        return f"{payload_b64}.{sig_b64}"

    def _sign(self, msg: bytes) -> bytes:
        return hmac.new(self._token_signing_key, msg, hashlib.sha256).digest()
