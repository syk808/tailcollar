"""Comprehensive parity, Jump-VaR optimization, Monte Carlo, and Risk Firewall tests for TailCollar."""

from __future__ import annotations

import random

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
