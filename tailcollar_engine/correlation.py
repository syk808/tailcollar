"""Multi-regime basis-risk & catalyst-correlation stress engine for TailCollar.

Pure Python standard-library implementation (zero numpy dependency) evaluating how
imperfect correlation (rho < 1.0) between a binary prediction-market catalyst E in {0,1}
and an adverse perpetual jump shock J in {0,1} impacts CVaR(99%), basis-miss probability
P(J=1, E=0), and liquidation probability across 10,000 common-random-number paths.
"""

from __future__ import annotations

import math
import random
from typing import Any


def bivariate_bernoulli_joint(
    p_jump: float,
    p_event: float,
    rho: float,
) -> tuple[float, float, float, float]:
    """Return exact (p11, p10, p01, p00) clamped to Frechet-Hoeffding bounds."""
    p = min(max(float(p_jump), 1e-6), 1.0 - 1e-6)
    q = min(max(float(p_event), 1e-6), 1.0 - 1e-6)
    r = min(max(float(rho), -1.0), 1.0)

    cov = r * math.sqrt(p * (1.0 - p) * q * (1.0 - q))
    lo = max(0.0, p + q - 1.0)
    hi = min(p, q)
    p11 = min(max(p * q + cov, lo), hi)
    p10 = max(0.0, p - p11)  # Basis miss: spot jumps down, event resolves NO
    p01 = max(0.0, q - p11)  # Windfall decoupling: event resolves YES without jump
    p00 = max(0.0, 1.0 - p11 - p10 - p01)
    return p11, p10, p01, p00


def _var_and_cvar99(losses: list[float]) -> tuple[float, float]:
    ordered = sorted(losses)
    idx = min(len(ordered) - 1, max(0, int(0.99 * len(ordered))))
    var99 = ordered[idx]
    tail = ordered[idx:]
    cvar99 = sum(tail) / max(1, len(tail))
    return var99, cvar99


def run_basis_risk_stress_grid(
    collateral_usd: float,
    perp_notional_usd: float,
    hedge_shares_usd: float,
    event_prob: float,
    jump_shock_pct: float = 0.18,
    annual_vol: float = 0.65,
    horizon_days: float = 7.0,
    rhos: tuple[float, ...] = (1.00, 0.90, 0.75, 0.55, 0.35),
    n_paths: int = 10_000,
    seed: int = 20261214,
) -> list[dict[str, Any]]:
    """Run 10,000-path correlated jump-diffusion stress tests across basis correlations rho."""
    rng = random.Random(seed)
    dt = horizon_days / 365.0
    sigma_dt = annual_vol * math.sqrt(dt)
    drift = -0.5 * (sigma_dt**2)

    # Common random numbers across rho slices for clean monotonic comparison
    diff_rets = [math.exp(drift + sigma_dt * rng.gauss(0.0, 1.0)) - 1.0 for _ in range(n_paths)]
    uniforms = [rng.random() for _ in range(n_paths)]

    direction = 1.0 if perp_notional_usd >= 0 else -1.0
    leverage = abs(perp_notional_usd) / collateral_usd
    hedge_cost_usd = hedge_shares_usd * event_prob

    rows: list[dict[str, Any]] = []
    for rho in rhos:
        p11, p10, p01, _ = bivariate_bernoulli_joint(event_prob, event_prob, rho)
        jump_cut = p11 + p10
        event_only_cut = jump_cut + p01

        unhedged_losses: list[float] = []
        collar_losses: list[float] = []
        u_liq_cnt = 0
        c_liq_cnt = 0

        for diff_ret, u in zip(diff_rets, uniforms):
            jump_hit = u < jump_cut
            event_fire = (u < p11) or (jump_cut <= u < event_only_cut)

            spot_ret = max(-0.95, diff_ret - (direction * jump_shock_pct if jump_hit else 0.0))
            perp_pnl = perp_notional_usd * spot_ret
            hedge_pnl = (hedge_shares_usd if event_fire else 0.0) - hedge_cost_usd

            u_ret = max(-1.0, perp_pnl / collateral_usd)
            c_ret = max(-1.0, (perp_pnl + hedge_pnl) / collateral_usd)
            if u_ret <= -0.90:
                u_liq_cnt += 1
            if c_ret <= -0.90:
                c_liq_cnt += 1
            unhedged_losses.append(-u_ret)
            collar_losses.append(-c_ret)

        u_var99, u_cvar99 = _var_and_cvar99(unhedged_losses)
        c_var99, c_cvar99 = _var_and_cvar99(collar_losses)
        cvar_red = ((u_cvar99 - c_cvar99) / u_cvar99 * 100.0) if u_cvar99 > 0 else 0.0

        rows.append(
            {
                "rho": round(float(rho), 2),
                "leverage": round(leverage, 2),
                "basis_miss_prob_pct": round(p10 * 100.0, 2),
                "unhedged_var99_pct": round(u_var99 * 100.0, 2),
                "collar_var99_pct": round(c_var99 * 100.0, 2),
                "unhedged_cvar99_pct": round(u_cvar99 * 100.0, 2),
                "collar_cvar99_pct": round(c_cvar99 * 100.0, 2),
                "cvar_reduction_pct": round(cvar_red, 1),
                "unhedged_liq_prob_pct": round((u_liq_cnt / n_paths) * 100.0, 2),
                "collar_liq_prob_pct": round((c_liq_cnt / n_paths) * 100.0, 2),
            }
        )
    return rows
