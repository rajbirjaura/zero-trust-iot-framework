# Zero-Trust Security Framework for IoT Devices

A production-style Python framework that demonstrates core zero-trust principles for IoT systems:

- **Strong device identity and challenge-response authentication**
- **Policy-based access control (action/resource/context aware)**
- **Continuous trust scoring from runtime behavior**
- **Short-lived signed authorization tokens**

## Project Structure

- `src/zt_iot/device.py` - Device model + registry + authentication
- `src/zt_iot/policy.py` - Access requests, rules, and policy engine
- `src/zt_iot/trust.py` - Trust score monitoring from security events
- `src/zt_iot/security.py` - End-to-end orchestration and token handling
- `tests/` - Automated tests

## Quick Start


python -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
pytest
python -m zt_iot


## Security Model Notes

1. Devices authenticate via HMAC challenge-response.
2. Every request is re-evaluated (no implicit trust from network location).
3. Trust score continuously adapts to observed behavior.
4. Authorization tokens are signed and short-lived.

