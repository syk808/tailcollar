"""Autonomous TailCollar Keeper CLI + bit-exact Python mirror of Solana Pyth PriceUpdateV2 parser.

Security properties:
- Fail-closed Pyth verification: never falls back to off-chain spot prices or emits Borsh payloads
  when Pyth owner/discriminator/VerificationLevel/feed_id/conf checks fail.
- Strict opposite-polarity catalyst pairing for both LONG (`BEARISH_TAIL`) and SHORT (`BULLISH_TAIL`).
- Exact bounded positive clock-skew parity (`PYTH_MAX_FUTURE_SKEW_SEC = 10`) with on-chain Rust.
"""

from __future__ import annotations

import argparse
import base64
import json
import struct
import time
from dataclasses import dataclass
from typing import Any

import httpx

from tailcollar_engine.feeds import (
    SOLANA_DEVNET_RPC,
    TAILCOLLAR_DEMO_VAULT_PDA,
    fetch_live_catalyst_markets,
    fetch_live_perp_markets,
)
from tailcollar_engine.portfolio import (
    BasketPolicySpec,
    CatalystLegSpec,
    build_guarded_drift_order,
    check_guarded_basket_rebalance,
    solve_optimal_basket_collar,
)
from tailcollar_engine.risk_firewall import (
    VaultPolicySpec,
    check_guarded_rebalance,
    solve_optimal_collar,
)

PYTH_RECEIVER_PROGRAM_ID = "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ"
PYTH_DEVNET_SOL_USD_ACCOUNT = "7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE"
PYTH_DEVNET_BTC_USD_ACCOUNT = "4cSM2e6rvbGQUFiJbqytoVMi5GgghSMr8LwVrT9VPSPo"
PYTH_DEVNET_ETH_USD_ACCOUNT = "42amVS4KgzR9rA28tkVYqVXjq9Qa8dcZQMbH5EYFX6XC"
PRICE_UPDATE_V2_DISCRIMINATOR = bytes([34, 241, 35, 99, 157, 126, 244, 205])
SOL_USD_FEED_ID = bytes.fromhex("ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d")
BTC_USD_FEED_ID = bytes.fromhex("e62df6c8b4a85fe1a67db44dc12de5db330f7ac66b72dc658afedf0f4a415b43")
ETH_USD_FEED_ID = bytes.fromhex("ff61491a931112ddf1bd8147cd1b641375f79f5825126d665480874634fd0ace")
PYTH_DEVNET_FEEDS: tuple[tuple[str, str, bytes, int], ...] = (
    ("SOL/USD", PYTH_DEVNET_SOL_USD_ACCOUNT, SOL_USD_FEED_ID, 0),
    ("BTC/USD", PYTH_DEVNET_BTC_USD_ACCOUNT, BTC_USD_FEED_ID, 1),
    ("ETH/USD", PYTH_DEVNET_ETH_USD_ACCOUNT, ETH_USD_FEED_ID, 2),
)
MIN_FULL_PRICE_UPDATE_V2_LEN = 133
MAX_ALLOWED_CONF_BPS = 500
PYTH_MAX_FUTURE_SKEW_SEC = 10


@dataclass(frozen=True)
class PythParseResult:
    ok: bool
    error_code: int
    error_name: str
    spot_price_e6: int = 0
    publish_time: int = 0
    conf_bps: int = 0
    posted_slot: int = 0
    raw_exponent: int = 0


def parse_and_verify_pyth_v2(
    account_owner: str,
    data: bytes,
    expected_feed_id: bytes = SOL_USD_FEED_ID,
    max_conf_bps: int = 100,
) -> PythParseResult:
    """Bit-exact Python integer mirror of `programs/tailcollar/src/pyth.rs::parse_and_verify_pyth_data`."""
    if account_owner != PYTH_RECEIVER_PROGRAM_ID:
        return PythParseResult(False, 6019, "InvalidPythOracle")
    if max_conf_bps <= 0 or max_conf_bps > MAX_ALLOWED_CONF_BPS:
        return PythParseResult(False, 6021, "OracleConfidenceTooWide")
    if len(data) < MIN_FULL_PRICE_UPDATE_V2_LEN:
        return PythParseResult(False, 6019, "InvalidPythOracle")
    if data[0:8] != PRICE_UPDATE_V2_DISCRIMINATOR:
        return PythParseResult(False, 6019, "InvalidPythOracle")
    if data[40] != 1:
        return PythParseResult(False, 6019, "InvalidPythOracle")
    if data[41:73] != expected_feed_id:
        return PythParseResult(False, 6020, "OracleFeedMismatch")

    raw_price = struct.unpack_from("<q", data, 73)[0]
    raw_conf = struct.unpack_from("<Q", data, 81)[0]
    exponent = struct.unpack_from("<i", data, 89)[0]
    publish_time = struct.unpack_from("<q", data, 93)[0]
    posted_slot = struct.unpack_from("<Q", data, 125)[0]

    if raw_price <= 0:
        return PythParseResult(False, 6007, "InvalidOraclePrice")
    if publish_time <= 0:
        return PythParseResult(False, 6009, "StaleOracleTimestamp")
    if exponent < -18 or exponent > 6:
        return PythParseResult(False, 6019, "InvalidPythOracle")

    conf_scaled = raw_conf * 10_000
    if conf_scaled > raw_price * max_conf_bps:
        return PythParseResult(False, 6021, "OracleConfidenceTooWide")

    conf_bps = (conf_scaled + raw_price - 1) // raw_price
    scale_exp = 6 + exponent
    if scale_exp >= 0:
        spot_price_e6 = raw_price * (10**scale_exp)
    else:
        spot_price_e6 = raw_price // (10 ** (-scale_exp))

    if spot_price_e6 <= 0:
        return PythParseResult(False, 6007, "InvalidOraclePrice")
    if spot_price_e6 >= (1 << 64):
        return PythParseResult(False, 6015, "MathOverflow")

    return PythParseResult(
        ok=True,
        error_code=0,
        error_name="OK",
        spot_price_e6=int(spot_price_e6),
        publish_time=int(publish_time),
        conf_bps=int(conf_bps),
        posted_slot=int(posted_slot),
        raw_exponent=int(exponent),
    )


def fetch_live_pyth_devnet_quote(
    account_pubkey: str = PYTH_DEVNET_SOL_USD_ACCOUNT,
    expected_feed_id: bytes = SOL_USD_FEED_ID,
    max_conf_bps: int = 100,
    rpc_url: str = SOLANA_DEVNET_RPC,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Fetch and strictly verify live Solana Devnet Pyth Receiver `PriceUpdateV2` account."""
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(
                rpc_url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAccountInfo",
                    "params": [account_pubkey, {"encoding": "base64"}],
                },
            )
            r.raise_for_status()
            val = (r.json().get("result") or {}).get("value")
            if not val:
                return {
                    "network_ok": True,
                    "verified": False,
                    "reachable": False,
                    "account": account_pubkey,
                    "error_code": 6019,
                    "error_name": "AccountNotFound",
                }
            owner = str(val.get("owner") or "")
            raw = base64.b64decode(val["data"][0])
            parsed = parse_and_verify_pyth_v2(owner, raw, expected_feed_id, max_conf_bps)
            now_ts = int(time.time())
            return {
                "network_ok": True,
                "verified": parsed.ok,
                "reachable": parsed.ok,
                "account": account_pubkey,
                "owner": owner,
                "feed_id_hex": expected_feed_id.hex(),
                "spot_price_usd": round(parsed.spot_price_e6 / 1e6, 6) if parsed.ok else 0.0,
                "spot_price_e6": parsed.spot_price_e6,
                "conf_bps": parsed.conf_bps,
                "publish_time": parsed.publish_time,
                "age_sec": (now_ts - parsed.publish_time) if parsed.publish_time > 0 else None,
                "posted_slot": parsed.posted_slot,
                "error_code": parsed.error_code,
                "error_name": parsed.error_name,
            }
    except Exception as exc:
        return {
            "network_ok": False,
            "verified": False,
            "reachable": False,
            "account": account_pubkey,
            "error_code": 6019,
            "error_name": f"RpcError: {exc}",
        }


def fetch_multi_asset_pyth_devnet_quotes(
    max_conf_bps: int = 100,
    max_staleness_sec: int = 60,
    rpc_url: str = SOLANA_DEVNET_RPC,
    timeout: float = 8.0,
) -> list[dict[str, Any]]:
    """Verify live Solana Devnet Pyth PriceUpdateV2 feeds across SOL/BTC/ETH with fail-closed staleness checks."""
    out: list[dict[str, Any]] = []
    for pair, acct, feed_id, drift_idx in PYTH_DEVNET_FEEDS:
        q = fetch_live_pyth_devnet_quote(
            account_pubkey=acct,
            expected_feed_id=feed_id,
            max_conf_bps=max_conf_bps,
            rpc_url=rpc_url,
            timeout=timeout,
        )
        age_sec = q.get("age_sec")
        if not q.get("verified"):
            guard_error_code = int(q.get("error_code") or 6019)
            guard_status = f"BLOCKED ({guard_error_code})"
            rebalance_allowed = False
        elif age_sec is None or age_sec > max_staleness_sec:
            guard_error_code = 6009
            guard_status = "STALE_ORACLE_BLOCKED (6009)"
            rebalance_allowed = False
        elif age_sec < -PYTH_MAX_FUTURE_SKEW_SEC:
            guard_error_code = 6010
            guard_status = "FUTURE_SKEW_BLOCKED (6010)"
            rebalance_allowed = False
        else:
            guard_error_code = 0
            guard_status = "LIVE_GUARD_PASS"
            rebalance_allowed = True

        out.append(
            {
                "pair": pair,
                "drift_market_index": drift_idx,
                "account": acct,
                "feed_id_hex": feed_id.hex(),
                "verified": bool(q.get("verified")),
                "rebalance_allowed": rebalance_allowed,
                "guard_status": guard_status,
                "spot_price_usd": q.get("spot_price_usd", 0.0),
                "conf_bps": q.get("conf_bps", 0),
                "publish_time": q.get("publish_time", 0),
                "age_sec": age_sec,
                "error_code": guard_error_code,
            }
        )
    return out


def fetch_live_vault_collateral_e6(
    vault_pda: str = TAILCOLLAR_DEMO_VAULT_PDA,
    rpc_url: str = SOLANA_DEVNET_RPC,
    timeout: float = 6.0,
) -> int | None:
    """Read live accounted `collateral_usdc_e6` (offset 112) from a deployed TailCollar PDA."""
    if not vault_pda:
        return None
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(
                rpc_url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAccountInfo",
                    "params": [vault_pda, {"encoding": "base64"}],
                },
            )
            r.raise_for_status()
            val = (r.json().get("result") or {}).get("value")
            if not val:
                return None
            raw = base64.b64decode(val["data"][0])
            if len(raw) < 120 or raw[0:7] != b"TCLRVLT":
                return None
            return int(struct.unpack_from("<Q", raw, 112)[0])
    except Exception:
        return None


def encode_pyth_guarded_rebalance_ix(
    target_perp_notional_e6: int,
    target_hedge_shares_e6: int,
    event_prob_bps: int,
    quoted_slippage_bps: int,
) -> bytes:
    """Serialize exact 21-byte Borsh payload for pinned-Pyth `ExecutePythGuardedRebalance` (tag=5)."""
    return struct.pack(
        "<BqQHH",
        5,
        int(target_perp_notional_e6),
        int(target_hedge_shares_e6),
        int(event_prob_bps),
        int(quoted_slippage_bps),
    )


def plan_live_pyth_rebalance(
    leverage: float = 2.0,
    max_conf_bps: int = 100,
    quoted_slippage_bps: int = 20,
    pyth_quote: dict[str, Any] | None = None,
    catalysts: list[dict[str, Any]] | None = None,
    collateral_usdc_e6: int | None = None,
) -> dict[str, Any]:
    """Fail-closed keeper planner: live Pyth Devnet quote + opposite-polarity catalyst + Borsh ix."""
    pyth = pyth_quote if pyth_quote is not None else fetch_live_pyth_devnet_quote(max_conf_bps=max_conf_bps)
    if not pyth.get("verified"):
        return {
            "pyth_devnet": pyth,
            "firewall_ok": False,
            "firewall_error": str(pyth.get("error_name") or "InvalidPythOracle"),
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
        }

    live_coll = collateral_usdc_e6 if collateral_usdc_e6 is not None else fetch_live_vault_collateral_e6()
    vault = VaultPolicySpec(
        collateral_usdc_e6=live_coll if (live_coll and live_coll > 0) else 100_000_000_000,
        max_leverage_bps=30_000,
        max_jump_var_bps=1_500,
        max_hedge_budget_bps=1_000,
        max_oracle_staleness_sec=60,
        max_slippage_bps=50,
        jump_shock_bps=1_800,
    )

    required_polarity = "BEARISH_TAIL" if leverage >= 0 else "BULLISH_TAIL"
    cats = catalysts if catalysts is not None else fetch_live_catalyst_markets(limit=8)
    cat = next((c for c in cats if c.get("polarity") == required_polarity), None)
    if cat is None:
        return {
            "pyth_devnet": pyth,
            "required_polarity": required_polarity,
            "firewall_ok": False,
            "firewall_error": "NoMatchingOppositeCatalyst",
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
        }

    perps = fetch_live_perp_markets(coins=("SOL",)) if catalysts is None else []
    funding_hr = perps[0]["funding_hourly"] if perps else 0.0
    spot_e6 = int(pyth["spot_price_e6"])
    pub_ts = int(pyth["publish_time"])
    now_ts = int(time.time())

    notional_e6 = int(round(vault.collateral_usdc_e6 * leverage))
    plan = solve_optimal_collar(
        vault=vault,
        target_perp_notional_e6=notional_e6,
        spot_price_e6=spot_e6,
        event_prob_bps=cat["yes_prob_bps"],
        funding_rate_hourly=funding_hr,
    )
    fw = check_guarded_rebalance(
        vault=vault,
        target_perp_notional_e6=notional_e6,
        target_hedge_shares_e6=plan.optimal_shares_e6,
        spot_price_e6=spot_e6,
        event_prob_bps=cat["yes_prob_bps"],
        oracle_publish_ts=pub_ts,
        current_unix_ts=now_ts,
        quoted_slippage_bps=quoted_slippage_bps,
        max_future_skew_sec=PYTH_MAX_FUTURE_SKEW_SEC,
    )
    ix_bytes = (
        encode_pyth_guarded_rebalance_ix(
            target_perp_notional_e6=notional_e6,
            target_hedge_shares_e6=plan.optimal_shares_e6,
            event_prob_bps=cat["yes_prob_bps"],
            quoted_slippage_bps=quoted_slippage_bps,
        )
        if fw.ok
        else b""
    )
    return {
        "pyth_devnet": pyth,
        "vault_collateral_usd": round(vault.collateral_usdc_e6 / 1e6, 2),
        "required_polarity": required_polarity,
        "catalyst": cat["question"],
        "catalyst_prob_bps": cat["yes_prob_bps"],
        "target_perp_notional_usd": round(notional_e6 / 1e6, 2),
        "optimal_hedge_shares_usd": round(plan.optimal_shares_e6 / 1e6, 2),
        "hedge_cost_pct": round(plan.hedge_cost_bps / 100.0, 2),
        "firewall_ok": fw.ok,
        "firewall_error": fw.error_name,
        "borsh_ix_len": len(ix_bytes),
        "borsh_ix_hex": ix_bytes.hex(),
    }


def encode_pyth_basket_rebalance_ix(
    target_perp_notional_e6: int,
    legs: list[CatalystLegSpec] | tuple[CatalystLegSpec, ...],
    quoted_slippage_bps: int,
    user_order_id: int = 1,
    dispatch_drift_cpi: bool = False,
) -> bytes:
    """Serialize exact Borsh payload for `ExecutePythBasketRebalance` (tag=8)."""
    buf = bytearray()
    buf += struct.pack("<BqI", 8, int(target_perp_notional_e6), len(legs))
    for leg in legs:
        buf += struct.pack("<QHH", int(leg.shares_e6), int(leg.event_prob_bps), int(leg.coverage_weight_bps))
    buf += struct.pack("<HBB", int(quoted_slippage_bps), int(user_order_id) & 0xFF, 1 if dispatch_drift_cpi else 0)
    return bytes(buf)


def plan_live_basket_rebalance(
    leverage: float = 2.0,
    max_conf_bps: int = 100,
    quoted_slippage_bps: int = 20,
    pyth_quote: dict[str, Any] | None = None,
    catalysts: list[dict[str, Any]] | None = None,
    collateral_usdc_e6: int | None = None,
    drift_market_index: int = 0,
) -> dict[str, Any]:
    """Fail-closed v0.3.0 multi-catalyst basket & Drift Protocol v2 CPI order planner."""
    pyth = pyth_quote if pyth_quote is not None else fetch_live_pyth_devnet_quote(max_conf_bps=max_conf_bps)
    if not pyth.get("verified"):
        return {
            "pyth_devnet": pyth,
            "firewall_ok": False,
            "firewall_error": str(pyth.get("error_name") or "InvalidPythOracle"),
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
            "drift_order": None,
        }

    required_polarity = "BEARISH_TAIL" if leverage >= 0 else "BULLISH_TAIL"
    cats = catalysts if catalysts is not None else fetch_live_catalyst_markets(limit=10)
    matching = [c for c in cats if c.get("polarity") == required_polarity]
    if not matching:
        return {
            "pyth_devnet": pyth,
            "required_polarity": required_polarity,
            "firewall_ok": False,
            "firewall_error": "NoMatchingOppositeCatalyst",
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
            "drift_order": None,
        }

    coll = collateral_usdc_e6 if (collateral_usdc_e6 and collateral_usdc_e6 > 0) else 100_000_000_000
    basket = BasketPolicySpec(
        collateral_usdc_e6=coll,
        max_leverage_bps=30_000,
        max_jump_var_bps=1_500,
        max_hedge_budget_bps=1_000,
        max_single_leg_bps=5_500,
        max_oracle_staleness_sec=60,
        max_slippage_bps=50,
        jump_shock_bps=1_800,
        drift_market_index=drift_market_index,
    )
    spot_e6 = int(pyth["spot_price_e6"])
    pub_ts = int(pyth["publish_time"])
    now_ts = int(time.time())
    notional_e6 = int(round(coll * leverage))

    solved = solve_optimal_basket_collar(basket, notional_e6, spot_e6, matching)
    if not solved["feasible"]:
        return {
            "pyth_devnet": pyth,
            "required_polarity": required_polarity,
            "firewall_ok": False,
            "firewall_error": solved["reason"],
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
            "drift_order": None,
        }

    legs = [
        CatalystLegSpec(
            shares_e6=int(leg["shares_e6"]),
            event_prob_bps=int(leg["event_prob_bps"]),
            coverage_weight_bps=int(leg["coverage_weight_bps"]),
            label=leg["label"],
            source=str(leg.get("source") or "Polymarket Live"),
        )
        for leg in solved["legs"]
    ]
    fw = check_guarded_basket_rebalance(
        basket=basket,
        target_perp_notional_e6=notional_e6,
        legs=legs,
        spot_price_e6=spot_e6,
        oracle_publish_ts=pub_ts,
        current_unix_ts=now_ts,
        quoted_slippage_bps=quoted_slippage_bps,
        max_future_skew_sec=PYTH_MAX_FUTURE_SKEW_SEC,
    )
    if not fw.ok:
        return {
            "pyth_devnet": pyth,
            "required_polarity": required_polarity,
            "firewall_ok": False,
            "firewall_error": fw.error_name,
            "borsh_ix_len": 0,
            "borsh_ix_hex": "",
            "drift_order": None,
        }

    drift = build_guarded_drift_order(
        target_perp_notional_e6=notional_e6,
        spot_price_e6=spot_e6,
        quoted_slippage_bps=quoted_slippage_bps,
        market_index=drift_market_index,
        user_order_id=1,
        current_unix_ts=now_ts,
        max_oracle_staleness_sec=basket.max_oracle_staleness_sec,
    )
    ix_bytes = encode_pyth_basket_rebalance_ix(
        target_perp_notional_e6=notional_e6,
        legs=legs,
        quoted_slippage_bps=quoted_slippage_bps,
        user_order_id=1,
        dispatch_drift_cpi=False,
    )
    return {
        "pyth_devnet": pyth,
        "required_polarity": required_polarity,
        "firewall_ok": True,
        "firewall_error": "OK",
        "legs": solved["legs"],
        "total_hedge_cost_pct": round((fw.total_hedge_cost_e6 / max(coll, 1)) * 100.0, 2),
        "max_leg_concentration_pct": round(fw.max_leg_concentration_bps / 100.0, 2),
        "protected_jump_loss_pct": round(fw.net_tail_loss_bps / 100.0, 2),
        "borsh_ix_len": len(ix_bytes),
        "borsh_ix_hex": ix_bytes.hex(),
        "drift_order": {
            "market_index": drift.market_index,
            "direction": "LONG" if drift.direction == 0 else "SHORT",
            "base_asset_amount": drift.base_asset_amount,
            "limit_price_usd": round(drift.price / 1e6, 6),
            "max_ts": drift.max_ts,
            "ix_len": drift.ix_len,
            "ix_data_hex": drift.ix_data_hex,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="TailCollar Autonomous Pyth-Guarded Keeper Planner")
    parser.add_argument("--leverage", type=float, default=2.0, help="Signed SOL-PERP leverage (default: 2.0)")
    parser.add_argument("--max-conf-bps", type=int, default=100, help="Max Pyth conf width in bps (default: 100)")
    args = parser.parse_args()
    out = plan_live_pyth_rebalance(leverage=args.leverage, max_conf_bps=args.max_conf_bps)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
