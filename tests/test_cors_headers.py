"""Browsers can only read x402 headers if CORS exposes them."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fail_closed import client  # noqa: F401


def test_cors_exposes_x402_headers():
    r = client.get("/health", headers={"Origin": "https://verifyproceed.com"})
    exposed = r.headers.get("access-control-expose-headers", "").upper()
    assert "PAYMENT-REQUIRED" in exposed and "PAYMENT-RESPONSE" in exposed
