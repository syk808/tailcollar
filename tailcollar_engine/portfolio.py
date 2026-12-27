"""Multi-Catalyst Event-Collar Portfolio Engine, Gaussian-Copula Basis-Risk MC,
and bit-exact Python mirrors of Solana `basket.rs` & Drift Protocol v2 `drift_cpi.rs` (v0.3.0).

Pure Python standard-library implementation (zero numpy/scipy dependency) guaranteeing
bit-identical deterministic enforcement with `programs/tailcollar/src/{basket,drift_cpi}.rs`.
"""

from __future__ import annotations

import math
import random
import struct
from dataclasses import dataclass
from statistics import NormalDist
from typing import Any

from tailcollar_engine.risk_firewall import BPS_DENOM, _ceil_div

MAX_BASKET_LEGS = 3
MIN_ALLOWED_SINGLE_LEG_BPS = 5_000
DRIFT_PROGRAM_ID = "dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH"
DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR = bytes([69, 161, 93, 202, 120, 126, 76, 185])
DRIFT_BASE_PRECISION = 1_000_000_000
DRIFT_BIT_FLAGS_STANDARD_LIMIT = 0
_STD_NORM = NormalDist(0.0, 1.0)
_U64_MAX = (1 << 64) - 1
_I64_MAX = (1 << 63) - 1


@dataclass(frozen=True)
class CatalystLegSpec:
    shares_e6: int
    event_prob_bps: int
    coverage_weight_bps: int
    label: str = ""
    source: str = "Polymarket Live"


@dataclass(frozen=True)
class BasketPolicySpec:
    collateral_usdc_e6: int
    max_leverage_bps: int = 30_000
    max_jump_var_bps: int = 1_500
    max_hedge_budget_bps: int = 1_000
    max_single_leg_bps: int = 5_500
    max_oracle_staleness_sec: int = 60
    max_slippage_bps: int = 50
    jump_shock_bps: int = 1_800
    drift_market_index: int = 0
    paused: bool = False
    perp_notional_e6: int = 0
    active_legs: tuple[CatalystLegSpec, ...] = ()
    last_spot_e6: int = 0
    last_rebalance_ts: int = 0


@dataclass(frozen=True)
class BasketFirewallResult:
    ok: bool
    error_code: int
    error_name: str
    leverage_bps: int = 0
    total_shares_e6: int = 0
    total_hedge_cost_e6: int = 0
    effective_gross_payout_e6: int = 0
    perp_jump_loss_e6: int = 0
    net_tail_loss_e6: int = 0
    net_tail_loss_bps: int = 0
    max_leg_concentration_bps: int = 0


def check_guarded_basket_rebalance(
    basket: BasketPolicySpec,
    target_perp_notional_e6: int,
    legs: list[CatalystLegSpec] | tuple[CatalystLegSpec, ...],
    spot_price_e6: int,
    oracle_publish_ts: int,
    current_unix_ts: int,
    quoted_slippage_bps: int,
    max_future_skew_sec: int = 0,
) -> BasketFirewallResult:
    """Bit-exact Python integer mirror of `programs/tailcollar/src/basket.rs::check_guarded_basket_rebalance_with_skew`."""
    if basket.paused:
        return BasketFirewallResult(False, 6002, "VaultPaused")
    if basket.perp_notional_e6 != 0 or len(basket.active_legs) > 0:
        return BasketFirewallResult(False, 6017, "EpochNotSettled")
    if basket.collateral_usdc_e6 <= 0:
        return BasketFirewallResult(False, 6016, "ZeroCollateral")
    if spot_price_e6 <= 0:
        return BasketFirewallResult(False, 6007, "InvalidOraclePrice")
    if target_perp_notional_e6 == 0 and len(legs) == 0:
        return BasketFirewallResult(False, 6023, "InvalidBasketParams")
    if len(legs) > MAX_BASKET_LEGS:
        return BasketFirewallResult(False, 6023, "InvalidBasketParams")
    if oracle_publish_ts <= 0 or current_unix_ts <= 0:
        return BasketFirewallResult(False, 6009, "StaleOracleTimestamp")
    if oracle_publish_ts > current_unix_ts + max(0, max_future_skew_sec):
        return BasketFirewallResult(False, 6010, "FutureOracleTimestamp")
    if oracle_publish_ts < current_unix_ts and (current_unix_ts - oracle_publish_ts) > basket.max_oracle_staleness_sec:
        return BasketFirewallResult(False, 6009, "StaleOracleTimestamp")
    if basket.last_rebalance_ts > 0 and oracle_publish_ts < basket.last_rebalance_ts:
        return BasketFirewallResult(False, 6009, "StaleOracleTimestamp")
    if quoted_slippage_bps < 0 or quoted_slippage_bps > basket.max_slippage_bps:
        return BasketFirewallResult(False, 6011, "SlippageLimitExceeded")

    coll = basket.collateral_usdc_e6
    abs_notional = abs(target_perp_notional_e6)
    max_notional = (coll * basket.max_leverage_bps) // BPS_DENOM
    if abs_notional > max_notional:
        return BasketFirewallResult(False, 6012, "LeverageLimitExceeded")
    leverage_bps = (abs_notional * BPS_DENOM) // coll

    total_shares = 0
    total_hedge_cost = 0
    effective_gross_payout = 0
    max_leg_shares = 0
    max_leg_eff_gross = 0

    for leg in legs:
        if leg.shares_e6 <= 0:
            return BasketFirewallResult(False, 6023, "InvalidBasketParams")
        if leg.event_prob_bps <= 0 or leg.event_prob_bps >= BPS_DENOM:
            return BasketFirewallResult(False, 6008, "InvalidEventProbability")
        if leg.coverage_weight_bps > BPS_DENOM or leg.coverage_weight_bps <= leg.event_prob_bps:
            return BasketFirewallResult(False, 6023, "InvalidBasketParams")
        leg_cost = _ceil_div(leg.shares_e6 * leg.event_prob_bps, BPS_DENOM)
        leg_eff_gross = (leg.shares_e6 * leg.coverage_weight_bps) // BPS_DENOM
        total_shares += leg.shares_e6
        total_hedge_cost += leg_cost
        effective_gross_payout += leg_eff_gross
        if leg.shares_e6 > max_leg_shares:
            max_leg_shares = leg.shares_e6
        if leg_eff_gross > max_leg_eff_gross:
            max_leg_eff_gross = leg_eff_gross

    max_hedge_cost = (coll * basket.max_hedge_budget_bps) // BPS_DENOM
    if total_hedge_cost > max_hedge_cost:
        return BasketFirewallResult(False, 6013, "HedgeBudgetExceeded")

    max_conc_bps = 0
    if total_shares > 0:
        cap = basket.max_single_leg_bps
        shares_lhs = max_leg_shares * BPS_DENOM
        shares_rhs = total_shares * cap
        if shares_lhs > shares_rhs:
            return BasketFirewallResult(False, 6022, "LegConcentrationExceeded")
        shares_conc = _ceil_div(shares_lhs, total_shares)

        eff_conc = 0
        if effective_gross_payout > 0:
            eff_lhs = max_leg_eff_gross * BPS_DENOM
            eff_rhs = effective_gross_payout * cap
            if eff_lhs > eff_rhs:
                return BasketFirewallResult(False, 6022, "LegConcentrationExceeded")
            eff_conc = _ceil_div(eff_lhs, effective_gross_payout)
        max_conc_bps = max(shares_conc, eff_conc)

    perp_jump_loss = _ceil_div(abs_notional * basket.jump_shock_bps, BPS_DENOM)
    net_tail_loss = max(0, perp_jump_loss + total_hedge_cost - effective_gross_payout)
    max_tail_loss = (coll * basket.max_jump_var_bps) // BPS_DENOM
    if net_tail_loss > max_tail_loss:
        return BasketFirewallResult(False, 6014, "JumpVarLimitExceeded")

    net_tail_loss_bps = (net_tail_loss * BPS_DENOM) // coll
    return BasketFirewallResult(
        ok=True,
        error_code=0,
        error_name="OK",
        leverage_bps=leverage_bps,
        total_shares_e6=total_shares,
        total_hedge_cost_e6=total_hedge_cost,
        effective_gross_payout_e6=effective_gross_payout,
        perp_jump_loss_e6=perp_jump_loss,
        net_tail_loss_e6=net_tail_loss,
        net_tail_loss_bps=net_tail_loss_bps,
        max_leg_concentration_bps=max_conc_bps,
    )


def settle_basket_epoch_collateral(
    basket: BasketPolicySpec,
    realized_spot_e6: int,
    outcomes_mask: int,
) -> int:
    """Bit-exact Python integer mirror of `programs/tailcollar/src/basket.rs::settle_basket_epoch_collateral`."""
    if basket.perp_notional_e6 == 0 and len(basket.active_legs) == 0:
        raise ValueError("NoActivePosition")
    if realized_spot_e6 <= 0:
        raise ValueError("InvalidOraclePrice")
    n_legs = len(basket.active_legs)
    if n_legs > MAX_BASKET_LEGS or outcomes_mask < 0 or outcomes_mask >= (1 << n_legs):
        raise ValueError("InvalidBasketParams")

    equity = basket.collateral_usdc_e6
    if basket.perp_notional_e6 != 0 and basket.last_spot_e6 > 0:
        spot_diff = realized_spot_e6 - basket.last_spot_e6
        num = basket.perp_notional_e6 * spot_diff
        perp_pnl = -(abs(num) // basket.last_spot_e6) if num < 0 else (num // basket.last_spot_e6)
        equity += perp_pnl

    for i, leg in enumerate(basket.active_legs):
        if leg.shares_e6 > 0 and leg.event_prob_bps > 0:
            cost = _ceil_div(leg.shares_e6 * leg.event_prob_bps, BPS_DENOM)
            won = bool(outcomes_mask & (1 << i))
            equity += (leg.shares_e6 - cost) if won else -cost
    return max(0, equity)


@dataclass(frozen=True)
class DriftGuardedOrder:
    order_type: int
    market_type: int
    direction: int
    user_order_id: int
    base_asset_amount: int
    price: int
    market_index: int
    reduce_only: bool
    post_only: int
    bit_flags: int
    max_ts: int
    ix_data_hex: str
    ix_len: int


def build_guarded_drift_order(
    target_perp_notional_e6: int,
    spot_price_e6: int,
    quoted_slippage_bps: int,
    market_index: int,
    user_order_id: int,
    current_unix_ts: int,
    max_oracle_staleness_sec: int,
) -> DriftGuardedOrder:
    """Bit-exact Python mirror of `programs/tailcollar/src/drift_cpi.rs` Anchor `place_perp_order` payload."""
    if target_perp_notional_e6 == 0:
        raise ValueError("InvalidDriftCpi: zero perp notional")
    if spot_price_e6 <= 0:
        raise ValueError("InvalidOraclePrice")
    if quoted_slippage_bps < 0 or quoted_slippage_bps >= BPS_DENOM:
        raise ValueError("SlippageLimitExceeded")

    is_long = target_perp_notional_e6 > 0
    abs_notional = abs(target_perp_notional_e6)
    base_asset_amount = (abs_notional * DRIFT_BASE_PRECISION) // spot_price_e6
    if base_asset_amount <= 0 or base_asset_amount > _U64_MAX:
        raise ValueError("InvalidDriftCpi: invalid base_asset_amount")

    if is_long:
        limit_price = (spot_price_e6 * (BPS_DENOM + quoted_slippage_bps)) // BPS_DENOM
    else:
        limit_price = _ceil_div(spot_price_e6 * (BPS_DENOM - quoted_slippage_bps), BPS_DENOM)
    if limit_price <= 0 or limit_price > _U64_MAX:
        raise ValueError("InvalidDriftCpi: invalid limit_price")

    max_ts = int(current_unix_ts) + int(max_oracle_staleness_sec)
    if max_ts <= 0 or max_ts > _I64_MAX:
        raise ValueError("MathOverflow: invalid max_ts")
    direction = 0 if is_long else 1  # PositionDirection::{Long=0, Short=1}

    # Exact Borsh layout of drift::state::order_params::OrderParams (48 bytes with discriminator, bit_flags=0)
    ix = (
        DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR
        + struct.pack(
            "<BBBBQQHBBBBqBBBBBB",
            1,  # OrderType::Limit
            1,  # MarketType::Perp
            direction,
            int(user_order_id) & 0xFF,
            int(base_asset_amount),
            int(limit_price),
            int(market_index),
            0,  # reduce_only = false
            0,  # PostOnlyParam::None
            DRIFT_BIT_FLAGS_STANDARD_LIMIT,  # 0 (standard Limit+max_ts; Drift place_perp_order forbids IOC)
            1,  # max_ts = Some(...)
            max_ts,
            0,  # trigger_price = None
            0,  # OrderTriggerCondition::Above
            0,  # oracle_price_offset = None
            0,  # auction_duration = None
            0,  # auction_start_price = None
            0,  # auction_end_price = None
        )
    )
    return DriftGuardedOrder(
        order_type=1,
        market_type=1,
        direction=direction,
        user_order_id=int(user_order_id) & 0xFF,
        base_asset_amount=int(base_asset_amount),
        price=int(limit_price),
        market_index=int(market_index),
        reduce_only=False,
        post_only=0,
        bit_flags=DRIFT_BIT_FLAGS_STANDARD_LIMIT,
        max_ts=max_ts,
        ix_data_hex=ix.hex(),
        ix_len=len(ix),
    )


def gaussian_copula_coverage_weight_bps(p_jump: float, p_event: float, rho_latent: float) -> int:
    """Exact Gaussian-copula conditional hit probability P(E=1 | J=1) in bps via Simpson quadrature.

    Matches `run_multi_catalyst_copula_mc` with identical latent normal correlation `rho_latent`,
    eliminating any Bernoulli-vs-Gaussian calibration mismatch.
    """
    pj = min(max(float(p_jump), 1e-4), 0.9999)
    pe = min(max(float(p_event), 1e-4), 0.9999)
    rho = min(max(float(rho_latent), -0.999), 0.999)

    a = _STD_NORM.inv_cdf(1.0 - pj)
    b = _STD_NORM.inv_cdf(1.0 - pe)
    denom_s = math.sqrt(max(1e-12, 1.0 - rho * rho))

    hi = max(a + 8.0, 10.0)
    n_steps = 200
    h = (hi - a) / n_steps

    def integrand(z: float) -> float:
        cond_hit = 1.0 - _STD_NORM.cdf((b - rho * z) / denom_s)
        return _STD_NORM.pdf(z) * cond_hit

    total = integrand(a) + integrand(hi)
    for idx in range(1, n_steps):
        z = a + idx * h
        total += (4.0 if idx % 2 == 1 else 2.0) * integrand(z)
    joint_p11 = (h / 3.0) * total
    cond_prob = min(1.0, max(0.0, joint_p11 / pj))
    return max(1, min(10_000, int(math.floor(cond_prob * 10_000.0))))


def solve_optimal_basket_collar(
    basket: BasketPolicySpec,
    target_perp_notional_e6: int,
    spot_price_e6: int,
    candidates: list[dict[str, Any]],
    p_jump: float = 0.18,
) -> dict[str, Any]:
    """Allocate minimal cost-efficient diversified shares across up to 3 catalysts satisfying Solana Basket Firewall."""
    usable: list[dict[str, Any]] = []
    for c in candidates:
        raw_prob_bps = c.get("yes_prob_bps")
        if raw_prob_bps is not None:
            prob_bps = int(raw_prob_bps)
        else:
            prob_bps = int(round(float(c.get("yes_prob", 0.0)) * 10_000))
        if prob_bps <= 0 or prob_bps >= BPS_DENOM:
            continue

        rho = float(c.get("rho_to_jump", 0.78))
        raw_cov = c.get("coverage_weight_bps")
        if raw_cov is not None:
            w_bps = int(raw_cov)
        else:
            w_bps = gaussian_copula_coverage_weight_bps(p_jump, prob_bps / 10_000.0, rho)
        net_yield_bps = w_bps - prob_bps
        if net_yield_bps <= 0 or w_bps > BPS_DENOM:
            continue
        eff_ratio = net_yield_bps / float(prob_bps)
        usable.append({
            "label": str(c.get("question") or c.get("label") or "Catalyst"),
            "source": str(c.get("source") or "Polymarket Live"),
            "prob_bps": prob_bps,
            "coverage_weight_bps": w_bps,
            "rho_to_jump": round(rho, 2),
            "eff_ratio": eff_ratio,
        })

    usable.sort(key=lambda x: (-x["eff_ratio"], x["prob_bps"]))
    picked = usable[:MAX_BASKET_LEGS]
    if not picked:
        return {"feasible": False, "reason": "NoPositiveYieldCatalysts", "legs": [], "firewall": None}

    coll = basket.collateral_usdc_e6
    abs_notional = abs(target_perp_notional_e6)
    perp_jump_loss = _ceil_div(abs_notional * basket.jump_shock_bps, BPS_DENOM)
    max_tail_loss = (coll * basket.max_jump_var_bps) // BPS_DENOM
    gap = max(0, perp_jump_loss - max_tail_loss)

    n = len(picked)
    cap_frac = basket.max_single_leg_bps / float(BPS_DENOM)
    if n == 1 and cap_frac < 1.0:
        return {"feasible": False, "reason": "LegConcentrationExceeded", "legs": [], "firewall": None}

    # Allocate shares weighted by efficiency, then iteratively clamp BOTH raw share AND effective-payout concentrations
    raw_weights = [max(0.1, x["eff_ratio"]) for x in picked]
    tot_w = sum(raw_weights)
    fracs = [w / tot_w for w in raw_weights]
    safe_cap = max(1.0 / n, cap_frac - 0.01) if n >= 2 else 1.0

    def project_simplex_capped(vec: list[float], cap: float) -> list[float]:
        out = list(vec)
        for _ in range(10):
            excess = sum(max(0.0, f - cap) for f in out)
            if excess <= 1e-9:
                break
            free = [i for i, f in enumerate(out) if f < cap - 1e-9]
            if not free:
                return [1.0 / len(out)] * len(out)
            out = [min(f, cap) for f in out]
            free_sum = sum(out[i] for i in free)
            for i in free:
                out[i] += excess * (out[i] / free_sum if free_sum > 0 else 1.0 / len(free))
        return out

    fracs = project_simplex_capped(fracs, safe_cap)
    # Also ensure effective-gross payout weights `f_i * w_i / sum(f_j * w_j)` stay strictly <= safe_cap
    for _ in range(10):
        effs = [fracs[i] * picked[i]["coverage_weight_bps"] for i in range(n)]
        eff_tot = sum(effs)
        if eff_tot <= 0:
            break
        eff_fracs = [e / eff_tot for e in effs]
        if max(eff_fracs) <= safe_cap:
            break
        eff_fracs = project_simplex_capped(eff_fracs, safe_cap)
        raw_s = [eff_fracs[i] / picked[i]["coverage_weight_bps"] for i in range(n)]
        rs_tot = sum(raw_s)
        fracs = project_simplex_capped([r / rs_tot for r in raw_s], safe_cap)

    avg_net_per_share = sum(
        fracs[i] * ((picked[i]["coverage_weight_bps"] - picked[i]["prob_bps"]) / float(BPS_DENOM))
        for i in range(n)
    )
    total_shares_est = int(math.ceil(gap / max(avg_net_per_share, 1e-6))) if gap > 0 else 0
    # Proportional step size (0.1% of collateral, min $1) so small vaults never overshoot budget
    step = max(1_000_000, min(100_000_000, coll // 1_000))
    if total_shares_est > 0:
        total_shares_est = ((total_shares_est + step - 1) // step) * step

    legs: list[CatalystLegSpec] = []
    fw = BasketFirewallResult(False, 6014, "JumpVarLimitExceeded")
    for bump_iter in range(30):
        cand_total = total_shares_est + bump_iter * step
        if cand_total == 0:
            legs = []
        else:
            raw_alloc = [max(1_000_000, int(round(cand_total * f))) for f in fracs]
            legs = [
                CatalystLegSpec(
                    shares_e6=raw_alloc[i],
                    event_prob_bps=picked[i]["prob_bps"],
                    coverage_weight_bps=picked[i]["coverage_weight_bps"],
                    label=picked[i]["label"],
                    source=picked[i]["source"],
                )
                for i in range(n)
            ]
        fw = check_guarded_basket_rebalance(
            basket=basket,
            target_perp_notional_e6=target_perp_notional_e6,
            legs=legs,
            spot_price_e6=spot_price_e6,
            oracle_publish_ts=1_797_200_000,
            current_unix_ts=1_797_200_000,
            quoted_slippage_bps=min(20, basket.max_slippage_bps),
        )
        if fw.ok or fw.error_name != "JumpVarLimitExceeded":
            break

    return {
        "feasible": fw.ok,
        "reason": fw.error_name,
        "total_shares_usd": round(fw.total_shares_e6 / 1e6, 2) if fw.ok else round(sum(x.shares_e6 for x in legs) / 1e6, 2),
        "total_hedge_cost_usd": round(fw.total_hedge_cost_e6 / 1e6, 2) if fw.ok else 0.0,
        "total_hedge_cost_pct": round((fw.total_hedge_cost_e6 / max(coll, 1)) * 100.0, 2) if fw.ok else 0.0,
        "unhedged_jump_loss_pct": round((perp_jump_loss / max(coll, 1)) * 100.0, 2),
        "protected_jump_loss_pct": round(fw.net_tail_loss_bps / 100.0, 2) if fw.ok else round((perp_jump_loss / max(coll, 1)) * 100.0, 2),
        "max_leg_concentration_pct": round(fw.max_leg_concentration_bps / 100.0, 2) if fw.ok else 0.0,
        "legs": [
            {
                "label": leg.label,
                "source": leg.source,
                "shares_e6": leg.shares_e6,
                "event_prob_bps": leg.event_prob_bps,
                "coverage_weight_bps": leg.coverage_weight_bps,
                "shares_usd": round(leg.shares_e6 / 1e6, 2),
                "prob_pct": round(leg.event_prob_bps / 100.0, 2),
                "coverage_weight_pct": round(leg.coverage_weight_bps / 100.0, 2),
                "cost_usd": round(_ceil_div(leg.shares_e6 * leg.event_prob_bps, BPS_DENOM) / 1e6, 2),
            }
            for leg in legs
        ],
        "firewall": fw,
    }


def _cholesky(mat: list[list[float]]) -> list[list[float]]:
    """Lower-triangular Cholesky decomposition for small SPD correlation matrices."""
    n = len(mat)
    L = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            s = sum(L[i][k] * L[j][k] for k in range(j))
            if i == j:
                val = mat[i][i] - s
                if val <= 1e-12:
                    raise ValueError("Correlation matrix is not positive definite")
                L[i][j] = math.sqrt(val)
            else:
                L[i][j] = (mat[i][j] - s) / L[j][j]
    return L


def _var_cvar99(losses: list[float]) -> tuple[float, float]:
    ordered = sorted(losses)
    idx = min(len(ordered) - 1, max(0, int(0.99 * len(ordered))))
    tail = ordered[idx:]
    return ordered[idx], sum(tail) / max(1, len(tail))


def validate_copula_correlation_regime(k: int, rho_jump_catalyst: float, rho_inter_catalyst: float) -> None:
    """Explicitly validate strict positive definiteness of the equi-correlated (k+1)x(k+1) copula matrix."""
    if k < 1 or k > MAX_BASKET_LEGS:
        raise ValueError("basket_legs must contain 1..=3 legs")
    if not (-0.999 < rho_jump_catalyst < 0.999):
        raise ValueError("rho_jump_catalyst must be strictly in (-0.999, 0.999)")
    if k >= 2:
        min_inter = -1.0 / (k - 1)
        if not (min_inter < rho_inter_catalyst < 0.999):
            raise ValueError(f"rho_inter_catalyst must be strictly in ({min_inter:.3f}, 0.999)")
        if (k * (rho_jump_catalyst**2)) >= (1.0 + (k - 1) * rho_inter_catalyst) - 1e-9:
            min_needed = (k * (rho_jump_catalyst**2) - 1.0) / (k - 1)
            raise ValueError(
                f"Non-SPD correlation regime: for k={k}, rho_jump={rho_jump_catalyst:.2f}, "
                f"need rho_inter > {min_needed:.3f}"
            )


def run_multi_catalyst_copula_mc(
    collateral_usd: float,
    perp_notional_usd: float,
    single_leg_shares_usd: float,
    single_leg_prob: float,
    basket_legs: list[tuple[float, float]],
    p_jump: float = 0.18,
    rho_jump_catalyst: float = 0.78,
    rho_inter_catalyst: float = 0.45,
    jump_shock_pct: float = 0.18,
    annual_vol: float = 0.65,
    horizon_days: float = 7.0,
    n_paths: int = 10_000,
    seed: int = 20261227,
) -> dict[str, Any]:
    """10,000-path Multivariate Gaussian-Copula MC comparing Unhedged vs Equal-Budget 1-Leg v0.2 vs 3-Leg Basket v0.3."""
    if collateral_usd <= 0:
        raise ValueError("collateral_usd must be positive")
    if n_paths <= 0:
        raise ValueError("n_paths must be positive")
    k = len(basket_legs)
    validate_copula_correlation_regime(k, rho_jump_catalyst, rho_inter_catalyst)

    dim = k + 1
    corr = [[1.0 if i == j else 0.0 for j in range(dim)] for i in range(dim)]
    for i in range(1, dim):
        corr[0][i] = corr[i][0] = rho_jump_catalyst
        for j in range(i + 1, dim):
            corr[i][j] = corr[j][i] = rho_inter_catalyst
    L = _cholesky(corr)

    z_thresh_jump = _STD_NORM.inv_cdf(1.0 - min(max(p_jump, 1e-4), 0.9999))
    z_thresh_single = _STD_NORM.inv_cdf(1.0 - min(max(single_leg_prob, 1e-4), 0.9999))
    z_thresh_legs = [_STD_NORM.inv_cdf(1.0 - min(max(p, 1e-4), 0.9999)) for _, p in basket_legs]

    rng = random.Random(seed)
    dt = horizon_days / 365.0
    sigma_dt = annual_vol * math.sqrt(dt)
    drift = -0.5 * (sigma_dt**2)
    direction = 1.0 if perp_notional_usd >= 0 else -1.0

    single_cost = single_leg_shares_usd * single_leg_prob
    basket_cost = sum(s * p for s, p in basket_legs)

    u_losses: list[float] = []
    s_losses: list[float] = []
    b_losses: list[float] = []
    jump_hits = 0
    single_basis_miss = 0
    basket_all_miss = 0
    u_liq = 0
    s_liq = 0
    b_liq = 0

    for _ in range(n_paths):
        indep = [rng.gauss(0.0, 1.0) for _ in range(dim)]
        z = [sum(L[i][m] * indep[m] for m in range(i + 1)) for i in range(dim)]
        diff_ret = math.exp(drift + sigma_dt * rng.gauss(0.0, 1.0)) - 1.0

        jump_hit = z[0] > z_thresh_jump
        single_fire = z[1] > z_thresh_single
        leg_fires = [z[i + 1] > z_thresh_legs[i] for i in range(k)]

        if jump_hit:
            jump_hits += 1
            if not single_fire:
                single_basis_miss += 1
            if not any(leg_fires):
                basket_all_miss += 1

        spot_ret = max(-0.95, diff_ret - (direction * jump_shock_pct if jump_hit else 0.0))
        perp_pnl = perp_notional_usd * spot_ret
        single_pnl = (single_leg_shares_usd if single_fire else 0.0) - single_cost
        basket_pnl = sum(s for (s, _), hit in zip(basket_legs, leg_fires) if hit) - basket_cost

        u_ret = max(-1.0, perp_pnl / collateral_usd)
        s_ret = max(-1.0, (perp_pnl + single_pnl) / collateral_usd)
        b_ret = max(-1.0, (perp_pnl + basket_pnl) / collateral_usd)

        if u_ret <= -0.90:
            u_liq += 1
        if s_ret <= -0.90:
            s_liq += 1
        if b_ret <= -0.90:
            b_liq += 1

        u_losses.append(-u_ret)
        s_losses.append(-s_ret)
        b_losses.append(-b_ret)

    u_var, u_cvar = _var_cvar99(u_losses)
    s_var, s_cvar = _var_cvar99(s_losses)
    b_var, b_cvar = _var_cvar99(b_losses)

    single_miss_cond = (single_basis_miss / max(1, jump_hits)) * 100.0
    basket_miss_cond = (basket_all_miss / max(1, jump_hits)) * 100.0
    miss_reduction = ((single_miss_cond - basket_miss_cond) / max(single_miss_cond, 1e-9)) * 100.0

    return {
        "paths": n_paths,
        "rho_jump_catalyst": rho_jump_catalyst,
        "rho_inter_catalyst": rho_inter_catalyst,
        "equal_budget_usd": round(basket_cost, 2),
        "single_budget_usd": round(single_cost, 2),
        "unhedged": {
            "var99_pct": round(u_var * 100.0, 2),
            "cvar99_pct": round(u_cvar * 100.0, 2),
            "liq_prob_pct": round((u_liq / n_paths) * 100.0, 2),
        },
        "single_catalyst_v02": {
            "var99_pct": round(s_var * 100.0, 2),
            "cvar99_pct": round(s_cvar * 100.0, 2),
            "liq_prob_pct": round((s_liq / n_paths) * 100.0, 2),
            "cond_basis_miss_pct": round(single_miss_cond, 2),
            "cvar_reduction_pct": round(((u_cvar - s_cvar) / max(u_cvar, 1e-9)) * 100.0, 1),
        },
        "basket_v03": {
            "var99_pct": round(b_var * 100.0, 2),
            "cvar99_pct": round(b_cvar * 100.0, 2),
            "liq_prob_pct": round((b_liq / n_paths) * 100.0, 2),
            "cond_all_miss_pct": round(basket_miss_cond, 2),
            "basis_miss_cut_vs_single_pct": round(miss_reduction, 1),
            "cvar_reduction_pct": round(((u_cvar - b_cvar) / max(u_cvar, 1e-9)) * 100.0, 1),
        },
    }
