"""Every paid x402 route charges the same configured price (default $0.001)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fail_closed import client, vp  # noqa: F401


def test_default_price_is_a_tenth_of_a_cent():
    assert vp.X402_PRICE_USD == "0.001"


def test_all_paid_routes_use_the_configured_price():
    for route in vp._x402_routes.values():
        assert [a.price for a in route.accepts] == [f"${vp.X402_PRICE_USD}"]


def test_402_body_and_capabilities_show_the_same_price():
    assert vp._payment_required_response().body.decode().count('"price":"0.001"') == 1
    caps = client.get("/v1/capabilities").json()
    assert caps["auth"]["x402_price_usd"] == "0.001"
    assert "$0.001" in caps["auth"]["x402"]
