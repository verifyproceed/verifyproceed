"""
Coverage matrix: what Guard and the Oracle actually verify.

Guard coverage is generated from build_guard_checks() itself, so it can never
drift from what the code really does. Oracle coverage is read from the
configured Chainlink feeds at runtime.
"""
from typing import Any, Callable, Dict, List, Optional

# Optional GuardRequest fields that unlock extra checks, with a sample value each.
_OPTIONAL_INPUTS: Dict[str, Any] = {
    "pair_address": "0x0000000000000000000000000000000000000001",
    "bridge_status_url": "https://status.example.com",
    "tx_hash": "0x" + "0" * 64,
    "spender": "0x0000000000000000000000000000000000000002",
    "approval_amount": "1000",
    "contract_address": "0x0000000000000000000000000000000000000003",
}

# What Guard does NOT do. Shown to every integrator so nobody mistakes a signal for proof.
GUARD_LIMITS: List[str] = [
    "No transaction simulation yet: Guard does not compute the balance or state changes of a transaction.",
    "approval_amount checks the requested amount and your allowlist; it does not read the on-chain allowance or score the spender.",
    "contract_verified means the source code is published on the block explorer, not that the code is safe.",
    "bridge_exploit_monitor reads the bridge's status page you provide; it is a signal, not exploit detection.",
    "rug_pull_risk uses liquidity, pair age and FDV-to-liquidity thresholds from DexScreener data.",
    "stablecoin_depeg uses off-chain price sources; see oracle coverage for Chainlink cross-checks.",
]


def _check_types(checks: List[Any]) -> List[str]:
    out: List[str] = []
    for c in checks:
        t = getattr(c, "type", None) or (c.get("type") if isinstance(c, dict) else None)
        if t and t not in out:
            out.append(t)
    return out


def guard_coverage(
    guard_request_cls: Any,
    build_checks: Callable[[Any], List[Any]],
    default_rpc_for_chain: Callable[[Optional[str]], Optional[str]],
    chains: List[str],
) -> Dict[str, Any]:
    """Per action: checks that always run, checks unlocked by optional inputs, and which input unlocks each."""
    actions = list(guard_request_cls.model_fields["action"].annotation.__args__)
    per_action: Dict[str, Any] = {}
    for action in actions:
        base = _check_types(build_checks(guard_request_cls(action=action, chain="base")))
        unlocked: Dict[str, List[str]] = {}
        for field, sample in _OPTIONAL_INPUTS.items():
            with_field = _check_types(build_checks(guard_request_cls(action=action, chain="base", **{field: sample})))
            added = [t for t in with_field if t not in base]
            if added:
                unlocked[field] = added
        full = _check_types(build_checks(guard_request_cls(action=action, chain="base", **_OPTIONAL_INPUTS)))
        per_action[action] = {
            "always_checked": base,
            "checked_when_you_pass": unlocked,
            "max_checks": full,
        }
    return {
        "chains_with_default_rpc": [c for c in chains if default_rpc_for_chain(c)],
        "other_chains": "Pass rpc_url to use any EVM chain; without it, network health is reported as a coverage gap.",
        "actions": per_action,
        "limits": GUARD_LIMITS,
    }


def oracle_coverage(chainlink_feeds: Dict[str, Dict[str, Any]], symbol_to_coingecko: Dict[str, str], feed_aliases: Dict[str, str]) -> Dict[str, Any]:
    """Which assets get an on-chain Chainlink cross-check on each chain, and which are off-chain only (and therefore never PROCEED)."""
    chains: Dict[str, Any] = {}
    for chain, feeds in chainlink_feeds.items():
        configured = sorted(sym for sym, cfg in feeds.items() if _feed_configured(cfg))
        unconfigured = sorted(sym for sym, cfg in feeds.items() if not _feed_configured(cfg))
        aliased = sorted(a for a, target in feed_aliases.items() if target in configured)
        known = set(symbol_to_coingecko)
        offchain_only = sorted(known - set(configured) - set(aliased))
        chains[chain] = {
            "chainlink_verified": configured + aliased,
            "chainlink_feed_not_configured": unconfigured,
            "offchain_price_only": offchain_only,
        }
    return {
        "chains": chains,
        "rule": "An asset without a Chainlink cross-check is reported as asset_not_verified and the Oracle returns block, never proceed.",
    }


def _feed_configured(cfg: Any) -> bool:
    if not cfg:
        return False
    if isinstance(cfg, dict):
        addr = cfg.get("address") or cfg.get("proxy") or cfg.get("feed")
        return bool(addr)
    return bool(cfg)
