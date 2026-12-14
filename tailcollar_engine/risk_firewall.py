"""Bit-exact integer Risk Firewall mirror of `programs/tailcollar/src/risk.rs`
plus analytical Event-Collar optimizer and deterministic Jump-Diffusion Monte Carlo VaR/CVaR.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

BPS_DENOM = 10_000
MAX_ALLOWED_LEVERAGE_BPS = 100_000
MAX_ALLOWED_JUMP_VAR_BPS = 5_000
MAX_ALLOWED_HEDGE_BUDGET_BPS = 2_500
MAX_ALLOWED_JUMP_SHOCK_BPS = 8_000
MAX_ALLOWED_STALENESS_SEC = 3_600
MAX_ALLOWED_SLIPPAGE_BPS = 500


@dataclass(frozen=True)
class VaultPolicySpec:
    collateral_usdc_e6: int
    max_leverage_bps: int = 30_000
    max_jump_var_bps: int = 1_500
    max_hedge_budget_bps: int = 1_000
    max_oracle_staleness_sec: int = 60
    max_slippage_bps: int = 50
    jump_shock_bps: int = 1_800
    paused: bool = False
    perp_notional_e6: int = 0
    event_hedge_shares_e6: int = 0
    hedge_entry_prob_bps: int = 0
    last_spot_e6: int = 0


@dataclass(frozen=True)
class FirewallResult:
    ok: bool
    error_code: int
    error_name: str
    leverage_bps: int = 0
    hedge_cost_e6: int = 0
    perp_jump_loss_e6: int = 0
    hedge_net_payout_e6: int = 0
    net_tail_loss_e6: int = 0
    net_tail_loss_bps: int = 0


def _ceil_div(num: int, den: int) -> int:
    return (num + den - 1) // den


def check_guarded_rebalance(
    vault: VaultPolicySpec,
    target_perp_notional_e6: int,
    target_hedge_shares_e6: int,
    spot_price_e6: int,
    event_prob_bps: int,
    oracle_publish_ts: int,
    current_unix_ts: int,
    quoted_slippage_bps: int,
    max_future_skew_sec: int = 0,
) -> FirewallResult:
    """Bit-identical Python mirror of `programs/tailcollar/src/risk.rs::check_guarded_rebalance_with_skew`."""
    if vault.paused:
        return FirewallResult(False, 6002, "VaultPaused")
    if vault.perp_notional_e6 != 0 or vault.event_hedge_shares_e6 != 0:
        return FirewallResult(False, 6017, "EpochNotSettled")
    if vault.collateral_usdc_e6 <= 0:
        return FirewallResult(False, 6016, "ZeroCollateral")
    if spot_price_e6 <= 0:
        return FirewallResult(False, 6007, "InvalidOraclePrice")
    if event_prob_bps <= 0 or event_prob_bps >= BPS_DENOM:
        return FirewallResult(False, 6008, "InvalidEventProbability")
    if oracle_publish_ts <= 0 or current_unix_ts <= 0:
        return FirewallResult(False, 6009, "StaleOracleTimestamp")
    if oracle_publish_ts > current_unix_ts + max(0, max_future_skew_sec):
        return FirewallResult(False, 6010, "FutureOracleTimestamp")
    if oracle_publish_ts < current_unix_ts and (current_unix_ts - oracle_publish_ts) > vault.max_oracle_staleness_sec:
        return FirewallResult(False, 6009, "StaleOracleTimestamp")
    if quoted_slippage_bps < 0 or quoted_slippage_bps > vault.max_slippage_bps:
        return FirewallResult(False, 6011, "SlippageLimitExceeded")
    if target_hedge_shares_e6 < 0:
        return FirewallResult(False, 6006, "InvalidPolicyParams")

    coll = vault.collateral_usdc_e6
    abs_notional = abs(target_perp_notional_e6)
    max_notional = (coll * vault.max_leverage_bps) // BPS_DENOM
    if abs_notional > max_notional:
        return FirewallResult(False, 6012, "LeverageLimitExceeded")
    leverage_bps = (abs_notional * BPS_DENOM) // coll

    hedge_cost = _ceil_div(target_hedge_shares_e6 * event_prob_bps, BPS_DENOM)
    max_hedge_cost = (coll * vault.max_hedge_budget_bps) // BPS_DENOM
    if hedge_cost > max_hedge_cost:
        return FirewallResult(False, 6013, "HedgeBudgetExceeded")

    perp_jump_loss = _ceil_div(abs_notional * vault.jump_shock_bps, BPS_DENOM)
    hedge_net_payout = max(0, target_hedge_shares_e6 - hedge_cost)
    net_tail_loss = max(0, perp_jump_loss - hedge_net_payout)
    max_tail_loss = (coll * vault.max_jump_var_bps) // BPS_DENOM
    if net_tail_loss > max_tail_loss:
        return FirewallResult(False, 6014, "JumpVarLimitExceeded")

    net_tail_loss_bps = (net_tail_loss * BPS_DENOM) // coll
    return FirewallResult(
        ok=True,
        error_code=0,
        error_name="OK",
        leverage_bps=leverage_bps,
        hedge_cost_e6=hedge_cost,
        perp_jump_loss_e6=perp_jump_loss,
        hedge_net_payout_e6=hedge_net_payout,
        net_tail_loss_e6=net_tail_loss,
        net_tail_loss_bps=net_tail_loss_bps,
    )


def settle_epoch_collateral(vault: VaultPolicySpec, realized_spot_e6: int, event_occurred: bool) -> int:
    """Bit-identical integer mirror of `programs/tailcollar/src/risk.rs::settle_epoch_collateral`."""
    if vault.perp_notional_e6 == 0 and vault.event_hedge_shares_e6 == 0:
        raise ValueError("NoActivePosition")
    if realized_spot_e6 <= 0:
        raise ValueError("InvalidOraclePrice")
    equity = vault.collateral_usdc_e6
    if vault.perp_notional_e6 != 0 and vault.last_spot_e6 > 0:
        spot_diff = realized_spot_e6 - vault.last_spot_e6
        # Pure arbitrary-precision integer division truncating toward zero (exact Rust `i128` semantics)
        num = vault.perp_notional_e6 * spot_diff
        perp_pnl = -(abs(num) // vault.last_spot_e6) if num < 0 else (num // vault.last_spot_e6)
        equity += perp_pnl
    if vault.event_hedge_shares_e6 > 0 and vault.hedge_entry_prob_bps > 0:
        cost = _ceil_div(vault.event_hedge_shares_e6 * vault.hedge_entry_prob_bps, BPS_DENOM)
        equity += (vault.event_hedge_shares_e6 - cost) if event_occurred else -cost
    return max(0, equity)


@dataclass(frozen=True)
class OptimalCollarPlan:
    feasible: bool
    reason: str
    target_perp_notional_e6: int
    optimal_shares_e6: int
    hedge_cost_e6: int
    hedge_cost_bps: float
    unhedged_jump_loss_bps: float
    protected_jump_loss_bps: float
    carry_breakeven_days: float | None
    firewall: FirewallResult


def solve_optimal_collar(
    vault: VaultPolicySpec,
    target_perp_notional_e6: int,
    spot_price_e6: int,
    event_prob_bps: int,
    funding_rate_hourly: float = 0.0,
) -> OptimalCollarPlan:
    """Closed-form solver for the minimal binary event-hedge shares satisfying on-chain Jump-VaR."""
    coll = vault.collateral_usdc_e6
    abs_notional = abs(target_perp_notional_e6)
    perp_jump_loss = _ceil_div(abs_notional * vault.jump_shock_bps, BPS_DENOM)
    max_tail_loss = (coll * vault.max_jump_var_bps) // BPS_DENOM
    gap = max(0, perp_jump_loss - max_tail_loss)

    if event_prob_bps <= 0 or event_prob_bps >= BPS_DENOM:
        fw = FirewallResult(False, 6008, "InvalidEventProbability")
        return OptimalCollarPlan(False, "InvalidEventProbability", target_perp_notional_e6, 0, 0, 0.0, 0.0, 0.0, None, fw)

    # Exact integer ceiling for shares S such that S - ceil(S * p / 10000) >= gap
    # Since S - ceil(S*p/10000) = floor(S*(10000 - p)/10000), S >= ceil(gap * 10000 / (10000 - p))
    denom = BPS_DENOM - event_prob_bps
    shares = _ceil_div(gap * BPS_DENOM, denom) if gap > 0 else 0
    # Verify exact integer boundary (+1 safety bump if rounding fell 1 unit short)
    while shares > 0 and (shares - _ceil_div(shares * event_prob_bps, BPS_DENOM)) < gap:
        shares += 1

    fw = check_guarded_rebalance(
        vault=vault,
        target_perp_notional_e6=target_perp_notional_e6,
        target_hedge_shares_e6=shares,
        spot_price_e6=spot_price_e6,
        event_prob_bps=event_prob_bps,
        oracle_publish_ts=1_797_200_000,
        current_unix_ts=1_797_200_000,
        quoted_slippage_bps=min(15, vault.max_slippage_bps),
    )

    hedge_cost_e6 = _ceil_div(shares * event_prob_bps, BPS_DENOM)
    # Daily funding carry earned by the perp leg (positive if shorts earn positive funding or longs earn negative)
    sign_carry = -1.0 if target_perp_notional_e6 > 0 else 1.0
    daily_carry_e6 = abs_notional * (funding_rate_hourly * 24.0 * sign_carry)
    breakeven_days: float | None = None
    if hedge_cost_e6 == 0:
        breakeven_days = 0.0
    elif daily_carry_e6 > 0:
        breakeven_days = round(hedge_cost_e6 / daily_carry_e6, 2)

    return OptimalCollarPlan(
        feasible=fw.ok,
        reason=fw.error_name,
        target_perp_notional_e6=target_perp_notional_e6,
        optimal_shares_e6=shares,
        hedge_cost_e6=hedge_cost_e6,
        hedge_cost_bps=round((hedge_cost_e6 / max(coll, 1)) * 10_000, 2),
        unhedged_jump_loss_bps=round((perp_jump_loss / max(coll, 1)) * 10_000, 2),
        protected_jump_loss_bps=round((fw.net_tail_loss_e6 / max(coll, 1)) * 10_000, 2) if fw.ok else round((perp_jump_loss / max(coll, 1)) * 10_000, 2),
        carry_breakeven_days=breakeven_days,
        firewall=fw,
    )


def run_jump_diffusion_mc(
    collateral_usd: float,
    perp_notional_usd: float,
    hedge_shares_usd: float,
    event_prob: float,
    jump_shock_pct: float,
    annual_vol: float = 0.65,
    horizon_days: float = 14.0,
    n_paths: int = 10_000,
    seed: int = 20261214,
) -> dict[str, float]:
    """Deterministic Jump-Diffusion Monte Carlo comparing Unhedged Perp vs TailCollar Protected PnL."""
    rng = random.Random(seed)
    dt = horizon_days / 365.0
    sigma_dt = annual_vol * math.sqrt(dt)
    drift_dt = -0.5 * (annual_vol**2) * dt
    hedge_cost = hedge_shares_usd * event_prob
    direction = 1.0 if perp_notional_usd >= 0 else -1.0
    abs_n = abs(perp_notional_usd)

    unhedged_returns: list[float] = []
    collar_returns: list[float] = []
    unhedged_liq = 0
    collar_liq = 0

    for _ in range(n_paths):
        z = rng.gauss(0.0, 1.0)
        event_fires = rng.random() < event_prob
        # Adverse catalyst triggers a sharp jump against the perp leg
        jump_term = -direction * jump_shock_pct if event_fires else 0.0
        spot_ret = math.exp(drift_dt + sigma_dt * z) - 1.0 + jump_term
        spot_ret = max(-0.95, spot_ret)

        perp_pnl = perp_notional_usd * spot_ret
        unhedged_eq = max(0.0, collateral_usd + perp_pnl)
        if unhedged_eq <= 0.10 * collateral_usd:
            unhedged_liq += 1

        hedge_pnl = (hedge_shares_usd - hedge_cost) if event_fires else -hedge_cost
        collar_eq = max(0.0, collateral_usd + perp_pnl + hedge_pnl)
        if collar_eq <= 0.10 * collateral_usd:
            collar_liq += 1

        unhedged_returns.append((unhedged_eq - collateral_usd) / collateral_usd)
        collar_returns.append((collar_eq - collateral_usd) / collateral_usd)

    unhedged_returns.sort()
    collar_returns.sort()
    tail_idx = max(1, int(0.01 * n_paths))

    u_var99 = -unhedged_returns[tail_idx] * 100.0
    c_var99 = -collar_returns[tail_idx] * 100.0
    u_cvar99 = -(sum(unhedged_returns[:tail_idx]) / tail_idx) * 100.0
    c_cvar99 = -(sum(collar_returns[:tail_idx]) / tail_idx) * 100.0
    cvar_reduction_pct = ((u_cvar99 - c_cvar99) / max(u_cvar99, 1e-6)) * 100.0

    return {
        "paths": n_paths,
        "leverage": round(abs_n / max(collateral_usd, 1e-6), 2),
        "unhedged_var99_pct": round(u_var99, 2),
        "collar_var99_pct": round(c_var99, 2),
        "unhedged_cvar99_pct": round(u_cvar99, 2),
        "collar_cvar99_pct": round(c_cvar99, 2),
        "cvar_reduction_pct": round(cvar_reduction_pct, 1),
        "unhedged_liquidation_prob_pct": round((unhedged_liq / n_paths) * 100.0, 2),
        "collar_liquidation_prob_pct": round((collar_liq / n_paths) * 100.0, 2),
    }


def build_payoff_curve(
    collateral_usd: float,
    perp_notional_usd: float,
    hedge_shares_usd: float,
    event_prob: float,
) -> list[dict[str, float]]:
    """Generate clean spot-shock payoff points (-35% .. +35%) for Unhedged vs TailCollar (Event YES/NO)."""
    hedge_cost = hedge_shares_usd * event_prob
    points: list[dict[str, float]] = []
    for shock_pct in range(-35, 36, 5):
        r = shock_pct / 100.0
        perp_pnl = perp_notional_usd * r
        unhedged_pnl_pct = max(-100.0, (perp_pnl / collateral_usd) * 100.0)
        collar_yes_pct = max(-100.0, ((perp_pnl + hedge_shares_usd - hedge_cost) / collateral_usd) * 100.0)
        collar_no_pct = max(-100.0, ((perp_pnl - hedge_cost) / collateral_usd) * 100.0)
        points.append(
            {
                "spot_shock_pct": float(shock_pct),
                "unhedged_pnl_pct": round(unhedged_pnl_pct, 2),
                "collar_event_yes_pct": round(collar_yes_pct, 2),
                "collar_event_no_pct": round(collar_no_pct, 2),
            }
        )
    return points
