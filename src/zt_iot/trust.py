from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Deque, Dict


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class Event:
    timestamp: datetime
    kind: str


class TrustMonitor:
    """Maintains continuous trust scores for devices based on behavior events."""

    _WEIGHTS = {
        "auth_success": +5,
        "auth_failure": -15,
        "policy_allow": +1,
        "policy_deny": -8,
        "anomaly": -20,
        "firmware_updated": +7,
    }

    def __init__(self, baseline: float = 70.0, window_minutes: int = 60) -> None:
        self._baseline = baseline
        self._window = timedelta(minutes=window_minutes)
        self._events: Dict[str, Deque[Event]] = {}

    def record(self, device_id: str, event_kind: str) -> None:
        if event_kind not in self._WEIGHTS:
            raise ValueError(f"Unknown event kind '{event_kind}'")
        events = self._events.setdefault(device_id, deque())
        events.append(Event(timestamp=_utc_now(), kind=event_kind))
        self._prune(device_id)

    def _prune(self, device_id: str) -> None:
        cutoff = _utc_now() - self._window
        events = self._events.setdefault(device_id, deque())
        while events and events[0].timestamp < cutoff:
            events.popleft()

    def trust_score(self, device_id: str) -> float:
        self._prune(device_id)
        events = self._events.get(device_id, deque())
        score = self._baseline
        for event in events:
            score += self._WEIGHTS[event.kind]
        return max(0.0, min(100.0, score))
