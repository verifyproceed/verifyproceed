"""Decide returns proceed with no model call when every check passes (except the ACP Evaluator path)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_fail_closed import client, vp, KEY, PASS, HARD, checks_return, llm_returns, key_ok  # noqa: F401

BODY = {"goal": "Confirm the Base network is live", "checks": [
    {"type": "rpc", "rpc_url": "https://mainnet.base.org", "method_name": "eth_blockNumber", "expect_hex_result": True}]}


def _model_must_not_run(monkeypatch):
    async def boom(payload):
        raise AssertionError("model was called")
    monkeypatch.setattr(vp, "llm_decide_openrouter", boom)


def test_decide_proceeds_without_model_when_checks_pass(monkeypatch, key_ok):
    checks_return(monkeypatch, PASS)
    _model_must_not_run(monkeypatch)
    r = client.post("/v1/decide", json=BODY, headers=KEY).json()
    assert r["verdict"] == "proceed" and r["decision"]["action"] == "execute"


def test_x402_decide_handler_is_deterministic_when_clean(monkeypatch):
    import asyncio
    checks_return(monkeypatch, PASS)
    _model_must_not_run(monkeypatch)
    r = asyncio.run(vp.x402_decide(vp.DecideRequest(**BODY), None))
    assert r.verdict == "proceed"


def test_decide_still_blocks_on_failed_check(monkeypatch, key_ok):
    checks_return(monkeypatch, HARD)
    _model_must_not_run(monkeypatch)
    assert client.post("/v1/decide", json=BODY, headers=KEY).json()["verdict"] == "block"


def test_acp_decide_still_asks_the_model(monkeypatch, key_ok):
    checks_return(monkeypatch, PASS)
    llm_returns(monkeypatch, {"verdict": "block", "confidence": 0.8, "risk": "high",
                              "decision": {"action": "halt", "reason": "deliverable incomplete"}, "failure_modes": []})
    assert client.post("/v1/acp/decide", json=BODY, headers=KEY).json()["verdict"] == "block"


def test_no_checks_still_goes_to_model(monkeypatch, key_ok):
    llm_returns(monkeypatch, {"verdict": "wait", "confidence": 0.5, "risk": "medium",
                              "decision": {"action": "retry", "reason": "nothing verified"}, "failure_modes": []})
    r = client.post("/v1/decide", json={"goal": "anything", "checks": []}, headers=KEY).json()
    assert r["verdict"] == "wait"
