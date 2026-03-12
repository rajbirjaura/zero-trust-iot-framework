from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
import hashlib
import secrets
from typing import Dict


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class Device:
    """Represents an IoT device with cryptographic identity material."""

    device_id: str
    device_type: str
    firmware_version: str
    location: str
    secret_key: bytes = field(repr=False)
    enabled: bool = True
    last_seen: datetime = field(default_factory=_utc_now)

    def issue_challenge(self) -> str:
        return secrets.token_hex(16)

    def sign_challenge(self, challenge: str) -> str:
        signature = hmac.new(self.secret_key, challenge.encode("utf-8"), hashlib.sha256)
        return signature.hexdigest()

    def verify_signature(self, challenge: str, signature_hex: str) -> bool:
        expected = self.sign_challenge(challenge)
        return hmac.compare_digest(expected, signature_hex)

    def touch(self) -> None:
        self.last_seen = _utc_now()


class DeviceRegistry:
    """Stores and manages device records."""

    def __init__(self) -> None:
        self._devices: Dict[str, Device] = {}

    def register(self, device: Device) -> None:
        if device.device_id in self._devices:
            raise ValueError(f"Device '{device.device_id}' already registered")
        self._devices[device.device_id] = device

    def get(self, device_id: str) -> Device:
        try:
            return self._devices[device_id]
        except KeyError as exc:
            raise KeyError(f"Unknown device '{device_id}'") from exc

    def disable(self, device_id: str) -> None:
        device = self.get(device_id)
        device.enabled = False

    def enable(self, device_id: str) -> None:
        device = self.get(device_id)
        device.enabled = True

    def authenticate(self, device_id: str, challenge: str, signature_hex: str) -> bool:
        device = self.get(device_id)
        if not device.enabled:
            return False
        if device.verify_signature(challenge, signature_hex):
            device.touch()
            return True
        return False

    def all_devices(self) -> list[Device]:
        return list(self._devices.values())
