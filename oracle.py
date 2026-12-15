"""
oracle.py — VerifyProceed Risk Oracle
======================================

This is the "actual oracle" behind the /v1/oracle endpoint.

What makes this a *real* oracle instead of a marketing label:

1. It reads prices directly from an on-chain Chainlink price feed contract
   (a real "oracle" in the crypto sense: a trusted, decentralized on-chain
   data source) via a raw `eth_call`, not just a REST API guess.

2. It cross-checks that on-chain price against an independent off-chain
   source (CoinGecko / DeFiLlama). If the two disagree by more than a
   small tolerance, that is itself a red flag worth surfacing — either
   the market is moving very fast, or one of the two sources is stale
   or wrong. A single source can't tell you that; two sources can.

3. Every verdict is produced by fixed, deterministic threshold rules —
   not by asking an LLM "does this look OK?". Given the exact same
   on-chain and market data, this endpoint always returns the exact
   same verdict. That is what makes it auditable and trustworthy
   instead of a probabilistic guess. (The older /v1/decide and
   /v1/guard endpoints in app.py still use an LLM for open-ended
   "goal" reasoning — that's a reasonable design for THAT product,
   but a safety oracle should not be a coin flip through GPT.)

4. Every feed this module trusts is self-verified on every read: before
   trusting a price, it also calls `description()` on the same contract
   and confirms the on-chain text actually matches the asset you asked
   about. If someone pastes in a wrong or malicious contract address by
   mistake, this fails loudly ("feed_misconfigured") instead of quietly
   returning a plausible-looking wrong number.

Nothing in this file needs extra pip packages beyond httpx, which the
project already depends on. All the Ethereum ABI encoding/decoding for
the three read-only functions we call (decimals, description,
latestRoundData) is done by hand below — it's only a few lines each and
avoids pulling in web3.py just for three fixed function calls.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import time
import urllib.parse
from typing import Any, Dict, List, Literal, Optional, Tuple

import httpx
from pydantic import BaseModel, Field, AnyHttpUrl


# ──────────────────────────────────────────────────────────────────────────
# Config
# ──────────────────────────────────────────────────────────────────────────

DEFAULT_TIMEOUT_S = float(os.getenv("HTTP_TIMEOUT_S", "12"))

# How stale an on-chain price feed is allowed to be before we call it
# "block"-worthy instead of just a warning. Chainlink feeds publish their
# own heartbeat per feed (commonly 20 min - 24 hr depending on the asset),
# but rather than hardcode a guess per feed, this ships with one
# conservative default you can tune per deployment.
CHAINLINK_STALENESS_WARN_S = int(os.getenv("CHAINLINK_STALENESS_WARN_S", "1800"))   # 30 min
CHAINLINK_STALENESS_BLOCK_S = int(os.getenv("CHAINLINK_STALENESS_BLOCK_S", "7200"))  # 2 hr

# How far the on-chain Chainlink price is allowed to drift from the
# independent off-chain (CoinGecko/DeFiLlama) price before it's a warning
# or a hard block. This is the "two independent sources disagree" check.
PRICE_CROSS_CHECK_WARN_PCT = float(os.getenv("PRICE_CROSS_CHECK_WARN_PCT", "0.015"))   # 1.5%
PRICE_CROSS_CHECK_BLOCK_PCT = float(os.getenv("PRICE_CROSS_CHECK_BLOCK_PCT", "0.05"))  # 5%

# Stablecoin peg thresholds (same spirit as app.py's existing depeg check).
STABLECOIN_WARN_DEVIATION_PCT = float(os.getenv("STABLECOIN_WARN_DEVIATION_PCT", "0.005"))   # 0.5%
STABLECOIN_BLOCK_DEVIATION_PCT = float(os.getenv("STABLECOIN_BLOCK_DEVIATION_PCT", "0.02"))  # 2%

# Network congestion: how many multiples of the recent baseline gas price
# counts as "elevated" / "congested".
GAS_ELEVATED_MULTIPLE = float(os.getenv("GAS_ELEVATED_MULTIPLE", "1.5"))
GAS_CONGESTED_MULTIPLE = float(os.getenv("GAS_CONGESTED_MULTIPLE", "3.0"))

# How old the latest block is allowed to be before we consider the RPC
# node degraded/lagging (seconds).
MAX_BLOCK_AGE_S = int(os.getenv("MAX_BLOCK_AGE_S", "60"))

DEFAULT_RPC_BY_CHAIN = {
    "base": "https://mainnet.base.org",
    "ethereum": "https://ethereum-rpc.publicnode.com",
    "arbitrum": "https://arbitrum-one-rpc.publicnode.com",
    "optimism": "https://optimism-rpc.publicnode.com",
    "polygon": "https://polygon-bor-rpc.publicnode.com",
}

# Symbol -> CoinGecko asset id, for the independent off-chain price check.
SYMBOL_TO_COINGECKO_ID = {
    "USDC": "usd-coin",
    "USDT": "tether",
    "DAI": "dai",
    "USDE": "ethena-usde",
    "ETH": "ethereum",
    "WETH": "weth",
    "WBTC": "wrapped-bitcoin",
    "CBBTC": "coinbase-wrapped-btc",
    "CBETH": "coinbase-wrapped-staked-eth",
}

# Wrapped assets that track their underlying 1:1 and can use its Chainlink feed.
# (cbETH is NOT here: it accrues staking yield and trades above ETH.)
FEED_ALIASES = {"WETH": "ETH"}

# Assets whose "correct" price is $1.00 — these get a peg-deviation check
# in addition to (or instead of) a plain price-feed-health check.
STABLECOIN_SYMBOLS = {"USDC", "USDT", "DAI", "USDE", "FRAX", "LUSD", "USDS"}

# ── Chainlink price feed registry ──────────────────────────────────────────
# chain -> SYMBOL -> feed config. Every address below can be overridden by
# an environment variable without touching code (handy if a feed migrates
# to a new aggregator, which Chainlink does from time to time).
#
# IMPORTANT — read this before relying on this in production:
# The Base-network addresses below were sourced from public, independent
# references (not Anthropic/Cristian's own deployment) and are believed
# correct at time of writing, but "believed correct" is not good enough
# for something that gates real money. That's *why* every feed is
# self-verified on every single read (see verify_and_read_feed below): the
# code calls description() on the configured contract and refuses to trust
# the price unless the on-chain text actually matches. Before going live,
# double-check every address yourself against Chainlink's own page:
#   https://docs.chain.link/data-feeds/price-feeds/addresses?network=base
# and paste the "Proxy" address into the matching CHAINLINK_..._USD env
# var if it differs from the default below (see .env.example).
CHAINLINK_FEEDS: Dict[str, Dict[str, Dict[str, Any]]] = {
    "base": {
        "ETH": {
            "address": os.getenv("CHAINLINK_BASE_ETH_USD", "0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"),
            "expect_description_contains": ["ETH", "USD"],
        },
        "USDC": {
            # Left blank on purpose — fill in CHAINLINK_BASE_USDC_USD yourself
            # from the Chainlink page linked above. Until it's set, the
            # on-chain leg of the USDC check is skipped (the off-chain
            # CoinGecko/DeFiLlama peg check still runs).
            "address": os.getenv("CHAINLINK_BASE_USDC_USD", ""),
            "expect_description_contains": ["USDC", "USD"],
        },
    },
    "ethereum": {
        "ETH": {
            "address": os.getenv("CHAINLINK_ETHEREUM_ETH_USD", "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419"),
            "expect_description_contains": ["ETH", "USD"],
        },
        "USDC": {
            "address": os.getenv("CHAINLINK_ETHEREUM_USDC_USD", "0x8fFfffd4AfB6115b954Bd326cbe7B4bA576818f6"),
            "expect_description_contains": ["USDC", "USD"],
        },
    },
}


# ──────────────────────────────────────────────────────────────────────────
# Minimal, dependency-free Ethereum ABI encode/decode
# (only what's needed for decimals() / description() / latestRoundData())
# ──────────────────────────────────────────────────────────────────────────

_SELECTOR_DECIMALS = "0x313ce567"        # decimals() -> uint8
_SELECTOR_DESCRIPTION = "0x7284e416"     # description() -> string
_SELECTOR_LATEST_ROUND_DATA = "0xfeaf968c"  # latestRoundData() -> (uint80,int256,uint256,uint256,uint80)


def _decode_uint(word_hex: str) -> int:
    return int(word_hex, 16)


def _decode_int256(word_hex: str) -> int:
    value = int(word_hex, 16)
    if value >= 2**255:
        value -= 2**256
    return value


def _decode_latest_round_data(result_hex: str) -> Dict[str, int]:
    raw = result_hex[2:] if result_hex.startswith("0x") else result_hex
    words = [raw[i : i + 64] for i in range(0, len(raw), 64)]
    if len(words) < 5:
        raise ValueError(f"unexpected latestRoundData() result length: {len(raw)} hex chars")
    return {
        "round_id": _decode_uint(words[0]),
        "answer": _decode_int256(words[1]),
        "started_at": _decode_uint(words[2]),
        "updated_at": _decode_uint(words[3]),
        "answered_in_round": _decode_uint(words[4]),
    }


def _decode_string(result_hex: str) -> str:
    raw = bytes.fromhex(result_hex[2:] if result_hex.startswith("0x") else result_hex)
    if len(raw) < 64:
        return ""
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset : offset + 32], "big")
    string_bytes = raw[offset + 32 : offset + 32 + length]
    return string_bytes.decode("utf-8", errors="replace")


async def _validate_public_url(url: str) -> Tuple[bool, str]:
    """
    Same SSRF guard as app.py's _validate_public_url, duplicated here so
    oracle.py stays a self-contained module. Resolves the hostname and
    refuses to proceed if it points at a private, loopback, link-local
    (this catches cloud metadata endpoints like 169.254.169.254),
    multicast, reserved, or unspecified address. See app.py's copy of this
    function for the honest limitation (DNS rebinding) that a check-then-
    fetch pattern like this can't fully close.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False, "could not parse URL"

    if parsed.scheme not in ("http", "https"):
        return False, "only http/https URLs are allowed"

    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no hostname"

    if hostname.lower() == "localhost":
        return False, "requests to localhost are not allowed"

    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, hostname, None)
    except Exception as e:
        return False, f"could not resolve hostname: {str(e)[:150]}"

    if not infos:
        return False, "hostname did not resolve to any address"

    for info in infos:
        raw_ip = info[4][0]
        try:
            ip = ipaddress.ip_address(raw_ip.split("%")[0])
        except ValueError:
            return False, f"could not parse resolved address: {raw_ip}"
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False, f"hostname resolves to a non-public address ({raw_ip}) — not allowed"

    return True, ""


async def _eth_call(client: httpx.AsyncClient, rpc_url: str, to_address: str, data_hex: str) -> str:
    resp = await client.post(
        rpc_url,
        json={"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to_address, "data": data_hex}, "latest"]},
        timeout=DEFAULT_TIMEOUT_S,
    )
    resp.raise_for_status()
    payload = resp.json()
    if "error" in payload:
        raise RuntimeError(str(payload["error"])[:300])
    result = payload.get("result")
    if not result or result == "0x":
        raise RuntimeError("empty eth_call result (wrong address, or not a contract on this chain)")
    return result


# ──────────────────────────────────────────────────────────────────────────
# Individual checks
# ──────────────────────────────────────────────────────────────────────────

async def verify_and_read_feed(client: httpx.AsyncClient, rpc_url: str, feed_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Reads a Chainlink price feed AND verifies, on every call, that the
    contract at this address is actually the feed we think it is — by
    reading its on-chain description() and checking it contains the
    expected asset symbols. If the address is wrong, unreachable, or the
    description doesn't match, this returns ok=False with a clear reason
    instead of ever returning a number to trust.
    """
    address = feed_cfg.get("address") or ""
    if not address:
        return {"ok": False, "configured": False, "error": "no feed address configured"}

    try:
        description_hex = await _eth_call(client, rpc_url, address, _SELECTOR_DESCRIPTION)
        description = _decode_string(description_hex)

        expected_parts = feed_cfg.get("expect_description_contains", [])
        description_upper = description.upper()
        matches_expected = all(part.upper() in description_upper for part in expected_parts)
        if not matches_expected:
            return {
                "ok": False,
                "configured": True,
                "address": address,
                "on_chain_description": description,
                "error": f"feed_misconfigured: on-chain description '{description}' does not match expected {expected_parts}",
            }

        decimals_hex = await _eth_call(client, rpc_url, address, _SELECTOR_DECIMALS)
        decimals = _decode_uint(decimals_hex)

        round_hex = await _eth_call(client, rpc_url, address, _SELECTOR_LATEST_ROUND_DATA)
        round_data = _decode_latest_round_data(round_hex)

        if round_data["answer"] <= 0:
            return {"ok": False, "configured": True, "address": address, "error": f"non-positive answer from feed: {round_data['answer']}"}

        price = round_data["answer"] / (10**decimals)
        now = time.time()
        staleness_seconds = max(0, int(now - round_data["updated_at"]))

        return {
            "ok": True,
            "configured": True,
            "address": address,
            "on_chain_description": description,
            "price": price,
            "decimals": decimals,
            "updated_at": round_data["updated_at"],
            "staleness_seconds": staleness_seconds,
        }
    except Exception as e:
        return {"ok": False, "configured": True, "address": address, "error": str(e)[:300]}


async def fetch_offchain_price(client: httpx.AsyncClient, coingecko_id: str) -> Dict[str, Any]:
    """Independent off-chain reference price: CoinGecko, falling back to DeFiLlama. No API key required."""
    coingecko_key = os.getenv("COINGECKO_API_KEY", "")
    headers = {"x-cg-demo-api-key": coingecko_key} if coingecko_key else {}

    try:
        resp = await client.get(
            "https://api.coingecko.com/api/v3/simple/price",
            params={"ids": coingecko_id, "vs_currencies": "usd"},
            headers=headers,
            timeout=DEFAULT_TIMEOUT_S,
        )
        if resp.status_code == 200:
            price = resp.json().get(coingecko_id, {}).get("usd")
            if price is not None:
                return {"ok": True, "price": float(price), "source": "coingecko"}
    except Exception:
        pass

    try:
        resp = await client.get(f"https://coins.llama.fi/prices/current/coingecko:{coingecko_id}", timeout=DEFAULT_TIMEOUT_S)
        if resp.status_code == 200:
            coins = resp.json().get("coins", {})
            price = coins.get(f"coingecko:{coingecko_id}", {}).get("price")
            if price is not None:
                return {"ok": True, "price": float(price), "source": "defillama"}
    except Exception:
        pass

    return {"ok": False, "error": "price not found in any off-chain source"}


async def check_asset(client: httpx.AsyncClient, chain: str, symbol: str) -> Dict[str, Any]:
    """
    Full health check for one asset: reads the on-chain Chainlink feed (if
    configured for this chain), reads the independent off-chain price, and
    cross-checks the two. For stablecoins, also evaluates peg deviation
    against $1.00.
    """
    symbol_upper = symbol.upper()
    coingecko_id = SYMBOL_TO_COINGECKO_ID.get(symbol_upper)
    feed_cfg = CHAINLINK_FEEDS.get(chain, {}).get(FEED_ALIASES.get(symbol_upper, symbol_upper))
    rpc_url = DEFAULT_RPC_BY_CHAIN.get(chain)

    onchain: Dict[str, Any] = {"ok": False, "configured": False}
    if feed_cfg and rpc_url:
        onchain = await verify_and_read_feed(client, rpc_url, feed_cfg)

    offchain: Dict[str, Any] = {"ok": False}
    if coingecko_id:
        offchain = await fetch_offchain_price(client, coingecko_id)

    result: Dict[str, Any] = {
        "symbol": symbol_upper,
        "chain": chain,
        "onchain": onchain,
        "offchain": offchain,
        "is_stablecoin": symbol_upper in STABLECOIN_SYMBOLS,
    }

    # ── Cross-check: do the two independent sources agree? ──────────────
    if onchain.get("ok") and offchain.get("ok"):
        onchain_price = onchain["price"]
        offchain_price = offchain["price"]
        deviation_pct = abs(onchain_price - offchain_price) / offchain_price if offchain_price else 1.0
        result["price_cross_check_deviation_pct"] = round(deviation_pct, 6)
        if deviation_pct >= PRICE_CROSS_CHECK_BLOCK_PCT:
            result["price_feed_status"] = "fail"
            result["price_feed_detail"] = (
                f"{symbol_upper}: on-chain oracle (${onchain_price:.4f}) vs market (${offchain_price:.4f}) "
                f"disagree by {deviation_pct*100:.2f}% — do not trust this price right now"
            )
        elif deviation_pct >= PRICE_CROSS_CHECK_WARN_PCT:
            result["price_feed_status"] = "warn"
            result["price_feed_detail"] = f"{symbol_upper}: {deviation_pct*100:.2f}% deviation between on-chain oracle and market price"
        else:
            result["price_feed_status"] = "pass"
            result["price_feed_detail"] = f"{symbol_upper}: on-chain oracle and market price agree within {deviation_pct*100:.2f}%"
    elif onchain.get("ok"):
        result["price_feed_status"] = "pass"
        result["price_feed_detail"] = f"{symbol_upper}: on-chain oracle only (no independent off-chain price configured for cross-check)"
    elif offchain.get("ok"):
        result["price_feed_status"] = "skip"
        result["price_feed_detail"] = f"{symbol_upper}: no on-chain feed configured for {chain} — using off-chain price only, unverified"
    else:
        result["price_feed_status"] = "fail"
        result["price_feed_detail"] = f"{symbol_upper}: could not get a price from any source"

    # ── On-chain staleness ───────────────────────────────────────────────
    if onchain.get("ok"):
        staleness = onchain["staleness_seconds"]
        result["data_age_seconds"] = staleness
        if staleness >= CHAINLINK_STALENESS_BLOCK_S:
            result["price_feed_status"] = "fail"
            result["price_feed_detail"] = f"{symbol_upper}: on-chain oracle hasn't updated in {staleness}s — treat as unreliable"
        elif staleness >= CHAINLINK_STALENESS_WARN_S and result["price_feed_status"] == "pass":
            result["price_feed_status"] = "warn"
            result["price_feed_detail"] = f"{symbol_upper}: on-chain oracle is {staleness}s old — getting stale"

    # ── Stablecoin peg check (uses whichever price(s) are available) ────
    if result["is_stablecoin"]:
        reference_price = offchain["price"] if offchain.get("ok") else (onchain.get("price") if onchain.get("ok") else None)
        if reference_price is None:
            result["stablecoin_peg_status"] = "fail"
            result["stablecoin_peg_detail"] = f"{symbol_upper}: no price available to check peg"
        else:
            deviation_pct = abs(reference_price - 1.0)
            result["stablecoin_peg_deviation_pct"] = round(deviation_pct, 6)
            if deviation_pct >= STABLECOIN_BLOCK_DEVIATION_PCT:
                result["stablecoin_peg_status"] = "fail"
                result["stablecoin_peg_detail"] = f"{symbol_upper} at ${reference_price:.4f} — {deviation_pct*100:.2f}% off its $1.00 peg"
            elif deviation_pct >= STABLECOIN_WARN_DEVIATION_PCT:
                result["stablecoin_peg_status"] = "warn"
                result["stablecoin_peg_detail"] = f"{symbol_upper} at ${reference_price:.4f} — {deviation_pct*100:.2f}% off peg, watch closely"
            else:
                result["stablecoin_peg_status"] = "pass"
                result["stablecoin_peg_detail"] = f"{symbol_upper} holding its peg at ${reference_price:.4f}"

    return result


async def check_network_health(client: httpx.AsyncClient, chain: str) -> Dict[str, Any]:
    """Real RPC liveness + block recency + gas-price congestion, all from live on-chain data."""
    rpc_url = DEFAULT_RPC_BY_CHAIN.get(chain)
    if not rpc_url:
        return {"status": "skip", "detail": f"no default RPC configured for chain '{chain}'"}

    try:
        async def _get_latest_block():
            resp = await client.post(
                rpc_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": ["latest", False]},
                timeout=DEFAULT_TIMEOUT_S,
            )
            resp.raise_for_status()
            payload = resp.json()
            if "error" in payload:
                raise RuntimeError(str(payload["error"])[:300])
            return payload.get("result") or {}

        async def _get_gas_price():
            resp = await client.post(
                rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_gasPrice", "params": []}, timeout=DEFAULT_TIMEOUT_S
            )
            resp.raise_for_status()
            payload = resp.json()
            if "error" in payload:
                raise RuntimeError(str(payload["error"])[:300])
            return int(payload["result"], 16)

        async def _get_fee_history():
            # Recent base-fee history, used purely as a local baseline for
            # "is gas unusually high right now" — no external dependency.
            resp = await client.post(
                rpc_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "eth_feeHistory", "params": [20, "latest", []]},
                timeout=DEFAULT_TIMEOUT_S,
            )
            resp.raise_for_status()
            payload = resp.json()
            if "error" in payload:
                return []
            fees = payload.get("result", {}).get("baseFeePerGas", []) or []
            return [int(f, 16) for f in fees]

        block, gas_price, fee_history = await asyncio.gather(_get_latest_block(), _get_gas_price(), _get_fee_history())

        block_number = int(block.get("number", "0x0"), 16)
        block_timestamp = int(block.get("timestamp", "0x0"), 16)
        block_age_seconds = max(0, int(time.time() - block_timestamp))

        baseline = sorted(fee_history[:-1])[len(fee_history[:-1]) // 2] if len(fee_history) > 1 else None
        latest_fee = fee_history[-1] if fee_history else gas_price
        congestion_ratio = (latest_fee / baseline) if baseline else None

        issues: List[str] = []
        status = "pass"
        if block_age_seconds > MAX_BLOCK_AGE_S:
            status = "fail"
            issues.append(f"latest block is {block_age_seconds}s old (RPC node may be lagging)")

        if congestion_ratio is not None:
            if congestion_ratio >= GAS_CONGESTED_MULTIPLE:
                status = "fail" if status != "fail" else status
                issues.append(f"gas price is {congestion_ratio:.1f}x the recent baseline — network congested")
            elif congestion_ratio >= GAS_ELEVATED_MULTIPLE and status == "pass":
                status = "warn"
                issues.append(f"gas price is {congestion_ratio:.1f}x the recent baseline — mildly elevated")

        return {
            "status": status,
            "chain": chain,
            "block_number": block_number,
            "block_age_seconds": block_age_seconds,
            "gas_price_wei": gas_price,
            "gas_congestion_ratio": round(congestion_ratio, 2) if congestion_ratio is not None else None,
            "detail": "; ".join(issues) if issues else "RPC live, block recent, gas price normal",
        }
    except Exception as e:
        return {"status": "fail", "chain": chain, "detail": f"network health check failed: {str(e)[:200]}"}


async def check_bridge_status(client: httpx.AsyncClient, status_url: Optional[str]) -> Dict[str, Any]:
    """Same keyword-based bridge status check as app.py's bridge_exploit_monitor, kept self-contained here."""
    if not status_url:
        return {"status": "skip", "detail": "no bridge status URL configured for this request"}

    safe, reason = await _validate_public_url(status_url)
    if not safe:
        return {"status": "fail", "detail": f"blocked: {reason}"}

    danger_keywords = ["exploit", "incident", "degraded", "outage", "down", "halted", "paused", "security"]
    safe_keywords = ["operational", "all systems operational"]
    try:
        resp = await client.get(status_url, timeout=DEFAULT_TIMEOUT_S, follow_redirects=False)
        hops = 0
        while resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers and hops < 3:
            nxt = urllib.parse.urljoin(status_url, resp.headers["location"])
            safe, reason = await _validate_public_url(nxt)
            if not safe:
                return {"status": "fail", "detail": f"bridge status redirect blocked: {reason}"}
            status_url, hops = nxt, hops + 1
            resp = await client.get(status_url, timeout=DEFAULT_TIMEOUT_S, follow_redirects=False)
        text = (resp.text or "").lower()
        has_danger = any(k in text for k in danger_keywords)
        has_safe = any(k in text for k in safe_keywords)
        if resp.status_code != 200 or has_danger:
            return {"status": "fail", "detail": f"bridge status page reports a problem (HTTP {resp.status_code})"}
        return {"status": "pass" if has_safe else "warn", "detail": "bridge status page reports normal operation" if has_safe else "bridge status page reachable, no explicit all-clear found"}
    except Exception as e:
        return {"status": "warn", "detail": f"could not reach bridge status page: {str(e)[:200]}"}


async def check_liquidity_depth(client: httpx.AsyncClient, chain: Optional[str], pair_address: Optional[str]) -> Dict[str, Any]:
    """Same DexScreener-backed liquidity check app.py's other endpoints use, kept self-contained here."""
    if not (chain and pair_address):
        return {"status": "skip", "detail": "no DEX pair address configured for this request"}
    # Light sanity check: a real pair address is a plain token, never a URL
    # fragment or whitespace — this is the value we string-format straight
    # into a fixed-host DexScreener URL below.
    if any(c in pair_address for c in ("://", " ", "\n", "\t")):
        return {"status": "fail", "detail": "pair_address contains characters that are never valid in one"}
    try:
        resp = await client.get(f"https://api.dexscreener.com/latest/dex/pairs/{chain}/{pair_address}", timeout=DEFAULT_TIMEOUT_S)
        resp.raise_for_status()
        pairs = resp.json().get("pairs") or []
        if not pairs:
            return {"status": "fail", "detail": "pair not found on DexScreener"}
        pair = pairs[0]
        liquidity_usd = (pair.get("liquidity") or {}).get("usd")
        if liquidity_usd is None:
            return {"status": "warn", "detail": "liquidity data unavailable for this pair"}
        if liquidity_usd < 20000:
            return {"status": "fail", "detail": f"liquidity is only ${liquidity_usd:,.0f} — thin, high slippage risk"}
        if liquidity_usd < 50000:
            return {"status": "warn", "detail": f"liquidity is ${liquidity_usd:,.0f} — below the $50k comfort threshold"}
        return {"status": "pass", "detail": f"liquidity is ${liquidity_usd:,.0f}"}
    except Exception as e:
        return {"status": "warn", "detail": f"could not check liquidity: {str(e)[:200]}"}


# ──────────────────────────────────────────────────────────────────────────
# Request / response models + orchestration
# ──────────────────────────────────────────────────────────────────────────

class OracleRequest(BaseModel):
    action: Literal[
        "swap", "transfer", "bridge", "yield_deposit", "generic",
        "approve", "mint", "stake", "add_liquidity", "contract_call",
    ] = "generic"
    chain: str = "base"
    assets: List[str] = Field(default_factory=lambda: ["USDC"], description="Asset symbols to check, e.g. ['USDC','USDT']")
    amount_usd: Optional[float] = None
    pair_address: Optional[str] = Field(default=None, description="DEX pair address, for the liquidity-depth check")
    bridge_status_url: Optional[AnyHttpUrl] = Field(default=None, description="Status page URL, for the bridge-exploit check")


class OracleResponse(BaseModel):
    verdict: Literal["proceed", "wait", "block"]
    confidence: float
    risk: Literal["low", "medium", "high"]
    expires_in: int
    checks: Dict[str, str]
    reasoning: str
    data_age_seconds: int
    latency_ms: int
    evidence: Dict[str, Any]
    failure_modes: List[str]


async def run_oracle(payload: OracleRequest) -> OracleResponse:
    t0 = time.time()
    chain = (payload.chain or "base").lower()

    async with httpx.AsyncClient(verify=True) as client:
        asset_task = asyncio.gather(*[check_asset(client, chain, symbol) for symbol in payload.assets])
        network_task = check_network_health(client, chain)
        bridge_task = check_bridge_status(client, str(payload.bridge_status_url) if payload.bridge_status_url else None)
        liquidity_task = check_liquidity_depth(client, chain, payload.pair_address)

        asset_results, network_result, bridge_result, liquidity_result = await asyncio.gather(
            asset_task, network_task, bridge_task, liquidity_task
        )

    # ── Aggregate the per-asset checks into single overall statuses ─────
    def _worst(statuses: List[str]) -> str:
        if "fail" in statuses:
            return "fail"
        if "warn" in statuses:
            return "warn"
        if "pass" in statuses:
            return "pass"
        return "skip"

    stablecoin_statuses = [r["stablecoin_peg_status"] for r in asset_results if "stablecoin_peg_status" in r]
    price_feed_statuses = [r["price_feed_status"] for r in asset_results if "price_feed_status" in r]

    checks: Dict[str, str] = {
        "stablecoin_peg": _worst(stablecoin_statuses) if stablecoin_statuses else "skip",
        "price_feed_health": _worst(price_feed_statuses) if price_feed_statuses else "skip",
        "network_health": network_result.get("status", "skip"),
        "bridge_exploit_monitor": bridge_result.get("status", "skip"),
        "liquidity_depth": liquidity_result.get("status", "skip"),
    }

    # ── Collect human-readable reasons from anything that wasn't a clean pass ─
    reasons: List[str] = []
    for r in asset_results:
        if r.get("stablecoin_peg_status") in ("warn", "fail"):
            reasons.append(r["stablecoin_peg_detail"])
        if r.get("price_feed_status") in ("warn", "fail"):
            reasons.append(r["price_feed_detail"])
    if network_result.get("status") in ("warn", "fail"):
        reasons.append(network_result["detail"])
    if bridge_result.get("status") in ("warn", "fail"):
        reasons.append(bridge_result["detail"])
    if liquidity_result.get("status") in ("warn", "fail"):
        reasons.append(liquidity_result["detail"])

    all_statuses = list(checks.values())
    failure_modes: List[str] = []

    verified_any = any(st in ("pass", "warn", "fail") for st in all_statuses)
    # Every requested asset needs its own verified evidence. A healthy RPC says
    # nothing about the asset, so an asset with only an off-chain price
    # (price_feed_status == "skip") can never produce a proceed.
    unverified_assets = [r.get("symbol", "?") for r in asset_results if r.get("price_feed_status") == "skip"]

    if not verified_any:
        # Nothing could be checked (unsupported chain, unknown assets): an
        # oracle that verified nothing must not say proceed.
        verdict, risk, confidence = "block", "high", 0.9
        failure_modes.append("nothing_verified")
        reasons.append(f"nothing could be verified for chain '{chain}' and assets {payload.assets}")
    elif checks["network_health"] == "skip":
        verdict, risk, confidence = "block", "high", 0.85
        failure_modes.append("unsupported_chain")
        reasons.append(network_result.get("detail", f"chain '{chain}' is not supported"))
    elif "fail" in all_statuses:
        verdict, risk, confidence = "block", "high", 0.9
        failure_modes.append("hard_failure")
    elif unverified_assets:
        verdict, risk, confidence = "block", "high", 0.85
        failure_modes.append("asset_not_verified")
        reasons.append(
            f"no on-chain price feed for {', '.join(unverified_assets)} on {chain}; "
            "an off-chain price alone is not enough to proceed"
        )
    elif "warn" in all_statuses:
        verdict, risk, confidence = "wait", "medium", 0.75
        failure_modes.append("soft_warning")
    else:
        verdict, risk, confidence = "proceed", "low", 0.95

    skipped_count = sum(1 for s in all_statuses if s == "skip")
    if verdict == "proceed":
        confidence = max(0.5, round(confidence - 0.05 * skipped_count, 2))
    if skipped_count:
        failure_modes.append("partial_coverage")

    reasoning = "; ".join(reasons) if reasons else "All configured checks passed — safe to proceed."

    data_age_candidates = [r["data_age_seconds"] for r in asset_results if "data_age_seconds" in r]
    data_age_candidates.append(network_result.get("block_age_seconds", 0))
    data_age_seconds = max(data_age_candidates) if data_age_candidates else 0

    latency_ms = int((time.time() - t0) * 1000)

    return OracleResponse(
        verdict=verdict,
        confidence=confidence,
        risk=risk,
        expires_in=60 if verdict == "wait" else 300,
        checks=checks,
        reasoning=reasoning,
        data_age_seconds=data_age_seconds,
        latency_ms=latency_ms,
        evidence={
            "assets": asset_results,
            "network": network_result,
            "bridge": bridge_result,
            "liquidity": liquidity_result,
        },
        failure_modes=failure_modes,
    )
