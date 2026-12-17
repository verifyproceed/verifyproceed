"""BNB Smart Chain (bsc) support in Guard. No network: checks are faked."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fail_closed import client, vp, oracle, KEY, PASS, checks_return, key_ok  # noqa: F401  (fixture re-export)

BSC_RPC = "https://bsc-dataseed.bnbchain.org"


def test_bsc_has_a_default_rpc():
    assert vp._default_rpc_url_for_chain("bsc") == BSC_RPC
    assert vp._default_rpc_url_for_chain("BSC") == BSC_RPC


def test_guard_on_bsc_builds_network_and_market_checks():
    checks = vp.build_guard_checks(vp.GuardRequest(action="swap", chain="bsc", pair_address="0xpair"))
    types = [c.type for c in checks]
    assert types[0] == "rpc" and str(checks[0].rpc_url).rstrip("/") == BSC_RPC
    assert {"stablecoin_depeg", "dex_price", "rug_pull_risk"} <= set(types)
    dex = next(c for c in checks if c.type == "dex_price")
    assert dex.chain == "bsc"  # DexScreener's chain id for BNB Smart Chain


def test_bsc_is_not_reported_as_an_unsupported_chain():
    gaps = vp._guard_coverage_gaps(vp.GuardRequest(action="approve", chain="bsc", approval_amount="1"))
    assert not any("unsupported chain" in g for g in gaps)


def test_guard_on_bsc_proceeds_when_checks_pass(monkeypatch, key_ok):
    checks_return(monkeypatch, PASS)
    r = client.post("/v1/acp/guard", json={"action": "generic", "chain": "bsc"}, headers=KEY).json()
    assert r["verdict"] == "proceed"


def test_coverage_lists_bsc():
    cov = client.get("/v1/coverage").json()
    assert "bsc" in cov["guard"]["chains_with_default_rpc"]


def test_oracle_has_no_bsc_price_feeds_yet():
    # The Oracle's Chainlink registry does not include BSC; assets there must never proceed.
    assert "bsc" not in oracle.CHAINLINK_FEEDS


def test_bazaar_listing_mentions_bsc():
    import json
    blob = json.dumps(vp._x402_routes["POST /v1/x402/guard"].extensions, default=str)
    assert "bsc" in blob
