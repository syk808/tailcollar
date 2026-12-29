"""Comprehensive parity, Jump-VaR optimization, Monte Carlo, and Risk Firewall tests for TailCollar."""

from __future__ import annotations

import random
import struct

from tailcollar_engine.correlation import run_basis_risk_stress_grid
from tailcollar_engine.keeper import (
    PRICE_UPDATE_V2_DISCRIMINATOR,
    PYTH_MAX_FUTURE_SKEW_SEC,
    PYTH_RECEIVER_PROGRAM_ID,
    SOL_USD_FEED_ID,
    encode_pyth_basket_rebalance_ix,
    encode_pyth_guarded_rebalance_ix,
    parse_and_verify_pyth_v2,
    plan_live_basket_rebalance,
    plan_live_pyth_rebalance,
)
from tailcollar_engine.portfolio import (
    DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR,
    BasketPolicySpec,
    CatalystLegSpec,
    build_guarded_drift_order,
    check_guarded_basket_rebalance,
    run_multi_catalyst_copula_mc,
    settle_basket_epoch_collateral,
    solve_optimal_basket_collar,
)
from tailcollar_engine.risk_firewall import (
    VaultPolicySpec,
    check_guarded_rebalance,
    run_jump_diffusion_mc,
    settle_epoch_collateral,
    solve_optimal_collar,
)
from tailcollar_engine.simulator import run_tailcollar_snapshot


def _base_vault() -> VaultPolicySpec:
    return VaultPolicySpec(
        collateral_usdc_e6=100_000_000_000,
        max_leverage_bps=30_000,
        max_jump_var_bps=1_500,
        max_hedge_budget_bps=1_000,
        max_oracle_staleness_sec=60,
        max_slippage_bps=50,
        jump_shock_bps=1_800,
    )


def test_exact_rust_parity_guarded_rebalance_and_settlement():
    """Asserts bit-exact arithmetic equality with `programs/tailcollar/src/lib.rs` Rust unit tests."""
    v = _base_vault()
    res = check_guarded_rebalance(
        v,
        target_perp_notional_e6=200_000_000_000,
        target_hedge_shares_e6=26_000_000_000,
        spot_price_e6=60_000_000,
        event_prob_bps=1_800,
        oracle_publish_ts=1_700_000_000,
        current_unix_ts=1_700_000_025,
        quoted_slippage_bps=25,
    )
    assert res.ok
    assert res.leverage_bps == 20_000
    assert res.hedge_cost_e6 == 4_680_000_000
    assert res.perp_jump_loss_e6 == 36_000_000_000
    assert res.net_tail_loss_e6 == 14_680_000_000
    assert res.net_tail_loss_bps == 1_468

    settled_vault = VaultPolicySpec(
        collateral_usdc_e6=100_000_000_000,
        perp_notional_e6=200_000_000_000,
        event_hedge_shares_e6=26_000_000_000,
        hedge_entry_prob_bps=1_800,
        last_spot_e6=100_000_000,
    )
    assert settle_epoch_collateral(settled_vault, 82_000_000, True) == 85_320_000_000
    assert settle_epoch_collateral(settled_vault, 115_000_000, False) == 125_320_000_000
    assert settle_epoch_collateral(settled_vault, 40_000_000, False) == 0

    # Short perp parity with Rust `test_long_and_short_perp_epoch_settlement_tail_protection`
    short_vault = VaultPolicySpec(
        collateral_usdc_e6=100_000_000_000,
        perp_notional_e6=-200_000_000_000,
        event_hedge_shares_e6=26_000_000_000,
        hedge_entry_prob_bps=1_800,
        last_spot_e6=100_000_000,
    )
    assert settle_epoch_collateral(short_vault, 118_000_000, True) == 85_320_000_000
    assert settle_epoch_collateral(short_vault, 85_000_000, False) == 125_320_000_000


def test_all_adversarial_firewall_error_codes():
    v = _base_vault()
    assert check_guarded_rebalance(v, 200_000_000_000, 0, 60_000_000, 1_800, 1000, 1010, 10).error_name == "JumpVarLimitExceeded"
    assert check_guarded_rebalance(v, 350_000_000_000, 40_000_000_000, 60_000_000, 1_800, 1000, 1010, 10).error_name == "LeverageLimitExceeded"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1000, 1061, 10).error_name == "StaleOracleTimestamp"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, -10, 20, 10).error_name == "StaleOracleTimestamp"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 0, 20, 10).error_name == "StaleOracleTimestamp"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1050, 1000, 10).error_name == "FutureOracleTimestamp"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1000, 1010, 51).error_name == "SlippageLimitExceeded"
    assert check_guarded_rebalance(v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1000, 1010, -1).error_name == "SlippageLimitExceeded"
    assert check_guarded_rebalance(v, 200_000_000_000, 70_000_000_000, 60_000_000, 2_000, 1000, 1010, 10).error_name == "HedgeBudgetExceeded"
    assert check_guarded_rebalance(v, 50_000_000_000, 0, 60_000_000, 0, 1000, 1010, 10).error_name == "InvalidEventProbability"

    # Unsettled active epoch blocks second rebalance (prevents PnL/cost wipeout!)
    active = VaultPolicySpec(collateral_usdc_e6=100_000_000_000, perp_notional_e6=100_000_000_000)
    assert check_guarded_rebalance(active, 50_000_000_000, 0, 60_000_000, 1_800, 1000, 1010, 10).error_name == "EpochNotSettled"

    paused = VaultPolicySpec(collateral_usdc_e6=100_000_000_000, paused=True)
    assert check_guarded_rebalance(paused, 50_000_000_000, 0, 60_000_000, 1_800, 1000, 1010, 10).error_name == "VaultPaused"


def test_optimal_collar_solver_invariant_across_200_random_regimes():
    """Whenever `solve_optimal_collar` reports feasible, the Solana firewall MUST pass & optimal-1 shares MUST fail."""
    rng = random.Random(42)
    feasible_count = 0
    for _ in range(200):
        coll = rng.randint(25_000, 500_000) * 1_000_000
        shock_bps = rng.randint(1_000, 2_800)
        jvar_bps = rng.randint(800, 2_000)
        prob_bps = rng.randint(800, 4_500)
        lev_mult = rng.uniform(1.2, 2.9)
        sign = 1 if rng.random() > 0.5 else -1
        notional = sign * int(coll * lev_mult)

        v = VaultPolicySpec(
            collateral_usdc_e6=coll,
            max_leverage_bps=30_000,
            max_jump_var_bps=jvar_bps,
            max_hedge_budget_bps=1_500,
            jump_shock_bps=shock_bps,
        )
        plan = solve_optimal_collar(v, notional, 60_000_000, prob_bps)
        if plan.feasible:
            feasible_count += 1
            assert plan.firewall.ok
            assert plan.firewall.net_tail_loss_bps <= jvar_bps
            # Minimality check: removing 10 USDC of shares from a binding hedge must tighten or breach Jump-VaR
            if plan.optimal_shares_e6 > 10_000_000:
                tighter = check_guarded_rebalance(
                    v, notional, plan.optimal_shares_e6 - 10_000_000, 60_000_000, prob_bps, 1000, 1005, 10
                )
                assert not tighter.ok and tighter.error_name == "JumpVarLimitExceeded"
    assert feasible_count > 120


def test_jump_diffusion_mc_proves_tail_risk_reduction():
    mc = run_jump_diffusion_mc(
        collateral_usd=100_000.0,
        perp_notional_usd=200_000.0,
        hedge_shares_usd=35_000.0,
        event_prob=0.18,
        jump_shock_pct=0.22,
        annual_vol=0.55,
        horizon_days=7.0,
        n_paths=10_000,
    )
    assert mc["collar_cvar99_pct"] < mc["unhedged_cvar99_pct"] * 0.70
    assert mc["cvar_reduction_pct"] > 30.0
    assert mc["collar_liquidation_prob_pct"] <= mc["unhedged_liquidation_prob_pct"]


def test_offline_snapshot_end_to_end():
    snap = run_tailcollar_snapshot(include_live_feeds=False)
    assert snap["primary_benchmark"]["firewall_status"] == "OK"
    statuses = [r["status"] for r in snap["firewall_matrix"]]
    assert statuses == ["PASSED", "BLOCKED", "BLOCKED", "BLOCKED", "BLOCKED", "BLOCKED"]
    assert len(snap["primary_benchmark"]["payoff_curve"]) == 15
    assert len(snap["basis_risk_stress"]) == 5


def _build_pyth_v2_bytes(
    ver_level: int,
    feed_id: bytes,
    price: int,
    conf: int,
    expo: int,
    publish_time: int,
    posted_slot: int,
) -> bytes:
    buf = bytearray(134)
    buf[0:8] = PRICE_UPDATE_V2_DISCRIMINATOR
    buf[40] = ver_level
    buf[41:73] = feed_id
    struct.pack_into("<q", buf, 73, price)
    struct.pack_into("<Q", buf, 81, conf)
    struct.pack_into("<i", buf, 89, expo)
    struct.pack_into("<q", buf, 93, publish_time)
    struct.pack_into("<Q", buf, 125, posted_slot)
    return bytes(buf)


def test_pyth_v2_parser_exact_rust_parity_and_rejections():
    """Asserts bit-exact Pyth PriceUpdateV2 parity with `programs/tailcollar/src/pyth.rs`."""
    raw = _build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 5_795_260_300, 1_468_798, -8, 1_797_224_181, 532_835_000)
    ok = parse_and_verify_pyth_v2(PYTH_RECEIVER_PROGRAM_ID, raw, SOL_USD_FEED_ID, 100)
    assert ok.ok
    assert ok.spot_price_e6 == 57_952_603
    assert ok.conf_bps == 3
    assert ok.publish_time == 1_797_224_181

    assert parse_and_verify_pyth_v2("FakeOwner11111111111111111111111111111111111", raw).error_code == 6019
    partial = _build_pyth_v2_bytes(0, SOL_USD_FEED_ID, 5_795_260_300, 1_468_798, -8, 1_797_224_181, 1)
    assert parse_and_verify_pyth_v2(PYTH_RECEIVER_PROGRAM_ID, partial).error_code == 6019
    assert parse_and_verify_pyth_v2(PYTH_RECEIVER_PROGRAM_ID, raw, bytes([0xAA] * 32)).error_code == 6020
    wide = _build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 5_795_260_300, 116_000_000, -8, 1_797_224_181, 1)
    assert parse_and_verify_pyth_v2(PYTH_RECEIVER_PROGRAM_ID, wide, SOL_USD_FEED_ID, 100).error_code == 6021

    # Overflow parity with Rust (`MathOverflow = 6015` when scaled spot >= 2^64)
    huge = _build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 20_000_000, 1, 6, 1_797_224_181, 1)
    assert parse_and_verify_pyth_v2(PYTH_RECEIVER_PROGRAM_ID, huge, SOL_USD_FEED_ID, 100).error_code == 6015

    # Pinned-vault ExecutePythGuardedRebalance payload is 21 bytes (feed_id & max_conf_bps live in PDA)
    ix = encode_pyth_guarded_rebalance_ix(200_000_000_000, 26_000_000_000, 1_800, 20)
    assert len(ix) == 21 and ix[0] == 5

    # Positive clock-skew tolerance parity (+10s accepted, +11s rejected)
    v = _base_vault()
    assert check_guarded_rebalance(v, 200_000_000_000, 26_000_000_000, 60_000_000, 1_800, 1_010, 1_000, 20, max_future_skew_sec=PYTH_MAX_FUTURE_SKEW_SEC).ok
    assert (
        check_guarded_rebalance(v, 200_000_000_000, 26_000_000_000, 60_000_000, 1_800, 1_011, 1_000, 20, max_future_skew_sec=PYTH_MAX_FUTURE_SKEW_SEC).error_code
        == 6010
    )

    # Keeper fails CLOSED on unverified Pyth quote (never falls back to off-chain price!)
    bad_plan = plan_live_pyth_rebalance(
        leverage=2.0,
        pyth_quote={"verified": False, "error_name": "OracleConfidenceTooWide"},
        catalysts=[{"question": "BTC dip?", "polarity": "BEARISH_TAIL", "yes_prob_bps": 1800}],
        collateral_usdc_e6=100_000_000_000,
    )
    assert not bad_plan["firewall_ok"] and bad_plan["borsh_ix_hex"] == ""

    # Keeper fails CLOSED on short leverage when only BEARISH_TAIL catalysts exist (no double-down!)
    short_mismatch = plan_live_pyth_rebalance(
        leverage=-2.0,
        pyth_quote={"verified": True, "spot_price_e6": 58_000_000, "publish_time": 1_797_200_000},
        catalysts=[{"question": "BTC dip?", "polarity": "BEARISH_TAIL", "yes_prob_bps": 1800}],
        collateral_usdc_e6=100_000_000_000,
    )
    assert not short_mismatch["firewall_ok"]
    assert short_mismatch["firewall_error"] == "NoMatchingOppositeCatalyst"
    assert short_mismatch["borsh_ix_hex"] == ""


def test_basis_risk_correlation_monotonicity():
    """Lower catalyst-to-jump correlation rho increases basis-miss probability and reduces CVaR benefit."""
    rows = run_basis_risk_stress_grid(
        collateral_usd=100_000.0,
        perp_notional_usd=250_000.0,
        hedge_shares_usd=35_000.0,
        event_prob=0.20,
        jump_shock_pct=0.18,
        n_paths=6_000,
    )
    assert len(rows) == 5
    assert rows[0]["rho"] == 1.0 and rows[0]["basis_miss_prob_pct"] == 0.0
    assert rows[-1]["basis_miss_prob_pct"] > rows[1]["basis_miss_prob_pct"] > 0.0
    assert rows[0]["cvar_reduction_pct"] > rows[-1]["cvar_reduction_pct"]


def test_v03_basket_firewall_exact_rust_parity_and_drift_cpi_encoding():
    """Asserts bit-exact parity with `programs/tailcollar/src/{basket,drift_cpi}.rs`."""
    import pytest

    basket = BasketPolicySpec(
        collateral_usdc_e6=100_000_000_000,
        max_leverage_bps=30_000,
        max_jump_var_bps=1_500,
        max_hedge_budget_bps=1_000,
        max_single_leg_bps=5_500,
        max_oracle_staleness_sec=60,
        max_slippage_bps=50,
        jump_shock_bps=1_800,
        drift_market_index=0,
    )
    legs = [
        CatalystLegSpec(18_000_000_000, 1_800, 8_500, "Fed Hold"),
        CatalystLegSpec(15_000_000_000, 1_400, 8_000, "BTC Stress"),
        CatalystLegSpec(13_000_000_000, 1_200, 7_500, "Tariff Shock"),
    ]
    chk = check_guarded_basket_rebalance(basket, 250_000_000_000, legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10)
    assert chk.ok
    assert chk.total_shares_e6 == 46_000_000_000
    assert chk.total_hedge_cost_e6 == 6_900_000_000
    assert chk.effective_gross_payout_e6 == 37_050_000_000
    assert chk.net_tail_loss_e6 == 14_850_000_000
    assert chk.net_tail_loss_bps == 1_485
    assert chk.max_leg_concentration_bps == 4_130

    # B2 attack 1: 1-leg concentration bypass -> 6022
    one_leg = [CatalystLegSpec(50_000_000_000, 1_400, 9_000)]
    assert check_guarded_basket_rebalance(basket, 250_000_000_000, one_leg, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10).error_code == 6022

    # B2 attack 2: Dummy-leg dilution (w <= p) -> 6023
    dummy = [CatalystLegSpec(42_000_000_000, 1_500, 9_000), CatalystLegSpec(35_000_000_000, 100, 100)]
    assert check_guarded_basket_rebalance(basket, 250_000_000_000, dummy, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10).error_code == 6023

    # B2 attack 3: Effective-payout concentration > 55% even when raw shares are 50/50 -> 6022
    eff_conc = [CatalystLegSpec(30_000_000_000, 1_500, 9_000), CatalystLegSpec(30_000_000_000, 1_500, 3_000)]
    assert check_guarded_basket_rebalance(basket, 250_000_000_000, eff_conc, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10).error_code == 6022

    # Cross-epoch monotonic Pyth watermark blocks reopening with older quote -> 6009
    monotone_basket = BasketPolicySpec(collateral_usdc_e6=100_000_000_000, max_single_leg_bps=5_500, last_rebalance_ts=1_700_000_005)
    assert check_guarded_basket_rebalance(monotone_basket, 250_000_000_000, legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10).error_code == 6009

    # Multi-leg exact settlement parity with Rust (mask = 0b101 -> $79,100)
    active_basket = BasketPolicySpec(
        collateral_usdc_e6=100_000_000_000,
        perp_notional_e6=250_000_000_000,
        active_legs=tuple(legs),
        last_spot_e6=100_000_000,
    )
    assert settle_basket_epoch_collateral(active_basket, 82_000_000, 0b101) == 79_100_000_000

    # Drift v2 CPI wire encoding bit-exact parity with Rust `drift_cpi.rs` (bit_flags=0, 48B)
    long_order = build_guarded_drift_order(250_000_000_000, 58_000_000, 20, 0, 7, 1_700_000_000, 60)
    assert long_order.ix_len == 48
    assert long_order.bit_flags == 0
    assert bytes.fromhex(long_order.ix_data_hex)[:8] == DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR
    assert long_order.ix_data_hex == "45a15dca787e4cb901010007c2829294eb030000a0c77603000000000000000000013cf1536500000000000000000000"
    assert long_order.base_asset_amount == 4_310_344_827_586
    assert long_order.price == 58_116_000

    short_order = build_guarded_drift_order(-200_000_000_000, 58_000_000, 20, 0, 8, 1_700_000_000, 60)
    assert short_order.price == 57_884_000

    # Non-SPD correlation regime raises explicit ValueError instead of silent Cholesky crash
    with pytest.raises(ValueError, match="Non-SPD"):
        run_multi_catalyst_copula_mc(100_000.0, 250_000.0, 30_000.0, 0.16, [(15_000.0, 0.16), (15_000.0, 0.14), (15_000.0, 0.12)], rho_jump_catalyst=0.76, rho_inter_catalyst=0.35, n_paths=100)

    # Basket Borsh ix serialization sanity (tag=8, 3 legs -> 53 bytes)
    ix = encode_pyth_basket_rebalance_ix(250_000_000_000, legs, 20, user_order_id=1, dispatch_drift_cpi=False)
    assert len(ix) == 53 and ix[0] == 8


def test_v03_multi_catalyst_copula_reduces_basis_miss_and_basket_keeper_fail_closed():
    import time

    basket = BasketPolicySpec(collateral_usdc_e6=100_000_000_000, max_single_leg_bps=5_500)
    cands = [
        {"question": "Fed hawkish hold?", "polarity": "BEARISH_TAIL", "yes_prob": 0.16, "yes_prob_bps": 1600, "rho_to_jump": 0.78},
        {"question": "BTC stress dip?", "polarity": "BEARISH_TAIL", "yes_prob": 0.14, "yes_prob_bps": 1400, "rho_to_jump": 0.78},
        {"question": "Tariff shock?", "polarity": "BEARISH_TAIL", "yes_prob": 0.12, "yes_prob_bps": 1200, "rho_to_jump": 0.78},
    ]
    plan = solve_optimal_basket_collar(basket, 200_000_000_000, 58_000_000, cands)
    assert plan["feasible"]
    assert len(plan["legs"]) == 3
    assert plan["max_leg_concentration_pct"] <= 55.0
    assert plan["protected_jump_loss_pct"] <= 15.0

    # Equal-budget apples-to-apples comparison at exact same Gaussian copula regime (rho_jump=0.78, rho_inter=0.45)
    basket_legs = [(leg["shares_usd"], leg["prob_pct"] / 100.0) for leg in plan["legs"]]
    budget = sum(s * p for s, p in basket_legs)
    single_prob = basket_legs[0][1]
    mc = run_multi_catalyst_copula_mc(
        collateral_usd=100_000.0,
        perp_notional_usd=200_000.0,
        single_leg_shares_usd=budget / single_prob,
        single_leg_prob=single_prob,
        basket_legs=basket_legs,
        p_jump=0.18,
        rho_jump_catalyst=0.78,
        rho_inter_catalyst=0.45,
        n_paths=6_000,
    )
    assert mc["basket_v03"]["cond_all_miss_pct"] < mc["single_catalyst_v02"]["cond_basis_miss_pct"] * 0.55
    assert mc["basket_v03"]["cvar99_pct"] < mc["single_catalyst_v02"]["cvar99_pct"]

    # Fail-closed keeper test on unverified Pyth quote
    bad = plan_live_basket_rebalance(leverage=2.0, pyth_quote={"verified": False, "error_name": "InvalidPythOracle"}, catalysts=cands)
    assert not bad["firewall_ok"] and bad["borsh_ix_hex"] == "" and bad["drift_order"] is None

    # Exact integer leg preservation (H1 regression check: no float-rounding drift on coverage_weight_bps!)
    fresh = plan_live_basket_rebalance(
        leverage=2.0,
        pyth_quote={"verified": True, "spot_price_e6": 58_000_000, "publish_time": int(time.time()) - 5},
        catalysts=cands,
        collateral_usdc_e6=100_000_000_000,
    )
    assert fresh["firewall_ok"]
    assert fresh["borsh_ix_len"] == 53
    assert fresh["drift_order"]["ix_len"] == 48
    assert fresh["drift_order"]["ix_data_hex"].startswith("45a15dca787e4cb9")
    # Decode serialized leg 0 coverage_weight_bps from borsh_ix_hex and confirm exact match with solved integer!
    ix_bytes = bytes.fromhex(fresh["borsh_ix_hex"])
    _, _, leg0_cov_bps = struct.unpack_from("<QHH", ix_bytes, 13)
    assert leg0_cov_bps == fresh["legs"][0]["coverage_weight_bps"]


def test_v100_multi_asset_pyth_and_carry_breakeven_matrix(monkeypatch):
    import tailcollar_engine.keeper as keeper_mod
    from tailcollar_engine.keeper import PYTH_DEVNET_FEEDS, fetch_multi_asset_pyth_devnet_quotes
    from tailcollar_engine.simulator import build_carry_breakeven_matrix

    assert [pair for pair, _, _, _ in PYTH_DEVNET_FEEDS] == ["SOL/USD", "BTC/USD", "ETH/USD"]

    # Positive funding: SHORT earns carry (finite breakeven), LONG pays carry (None)
    v = _base_vault()
    rows_pos = build_carry_breakeven_matrix(v, spot_e6=60_000_000, event_prob_bps=1_800, funding_rate_hourly=0.000015)
    assert len(rows_pos) == 8
    short_2x = next(r for r in rows_pos if r["regime"] == "2.0x SHORT")
    long_2x = next(r for r in rows_pos if r["regime"] == "2.0x LONG")
    assert short_2x["feasible"] and short_2x["daily_carry_pct"] > 0 and short_2x["breakeven_days"] is not None
    assert long_2x["feasible"] and long_2x["daily_carry_pct"] < 0 and long_2x["breakeven_days"] is None
    assert short_2x["protected_jvar_pct"] <= 15.0

    # Negative funding symmetry: LONG earns carry (finite breakeven), SHORT pays carry (None)
    rows_neg = build_carry_breakeven_matrix(v, spot_e6=60_000_000, event_prob_bps=1_800, funding_rate_hourly=-0.000015)
    long_neg = next(r for r in rows_neg if r["regime"] == "2.0x LONG")
    short_neg = next(r for r in rows_neg if r["regime"] == "2.0x SHORT")
    assert long_neg["daily_carry_pct"] > 0 and long_neg["breakeven_days"] is not None
    assert short_neg["daily_carry_pct"] < 0 and short_neg["breakeven_days"] is None

    # Infeasible regime MUST return breakeven_days = None
    infeas = build_carry_breakeven_matrix(v, spot_e6=60_000_000, event_prob_bps=4_000, funding_rate_hourly=0.00002)
    assert any((not r["feasible"]) and (r["breakeven_days"] is None) for r in infeas)

    # Verify offline snapshot includes v1.0.0 release_version & carry_breakeven_matrix
    snap = run_tailcollar_snapshot(include_live_feeds=False)
    assert snap["release_version"] == "1.0.0"
    assert len(snap["carry_breakeven_matrix"]) == 8

    # Deterministic multi-asset guard tests covering LIVE_GUARD_PASS (0), STALE (6009), FUTURE (6010) & age_sec=None (6009)
    mock_quotes = iter([
        {"verified": True, "spot_price_usd": 60.0, "conf_bps": 4, "publish_time": 1000, "age_sec": 5, "error_code": 0},
        {"verified": True, "spot_price_usd": 50000.0, "conf_bps": 5, "publish_time": 900, "age_sec": 180, "error_code": 0},
        {"verified": True, "spot_price_usd": 1500.0, "conf_bps": 6, "publish_time": 1100, "age_sec": -25, "error_code": 0},
    ])
    monkeypatch.setattr(keeper_mod, "fetch_live_pyth_devnet_quote", lambda **_: next(mock_quotes))
    guarded = fetch_multi_asset_pyth_devnet_quotes(max_staleness_sec=60)
    assert guarded[0]["rebalance_allowed"] is True and guarded[0]["error_code"] == 0
    assert guarded[1]["rebalance_allowed"] is False and guarded[1]["error_code"] == 6009
    assert guarded[2]["rebalance_allowed"] is False and guarded[2]["error_code"] == 6010

    # age_sec=None MUST fail closed with 6009
    monkeypatch.setattr(
        keeper_mod,
        "fetch_live_pyth_devnet_quote",
        lambda **_: {"verified": True, "spot_price_usd": 60.0, "conf_bps": 4, "publish_time": 0, "age_sec": None, "error_code": 0},
    )
    missing_age = fetch_multi_asset_pyth_devnet_quotes(max_staleness_sec=60)
    assert all((not q["rebalance_allowed"]) and q["error_code"] == 6009 for q in missing_age)
