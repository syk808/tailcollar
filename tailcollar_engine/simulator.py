"""End-to-end TailCollar benchmark, live Perp x Catalyst scanner, and Risk Firewall proof exporter."""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path
from typing import Any

from tailcollar_engine.correlation import run_basis_risk_stress_grid
from tailcollar_engine.feeds import (
    fetch_live_catalyst_markets,
    fetch_live_perp_markets,
    probe_solana_devnet,
)
from tailcollar_engine.keeper import (
    fetch_live_pyth_devnet_quote,
    fetch_multi_asset_pyth_devnet_quotes,
)
from tailcollar_engine.portfolio import (
    DRIFT_PROGRAM_ID,
    BasketPolicySpec,
    build_guarded_drift_order,
    run_multi_catalyst_copula_mc,
    solve_optimal_basket_collar,
)
from tailcollar_engine.risk_firewall import (
    VaultPolicySpec,
    build_payoff_curve,
    check_guarded_rebalance,
    solve_optimal_collar,
)


def run_adversarial_firewall_matrix(vault: VaultPolicySpec, spot_e6: int) -> list[dict[str, Any]]:
    """Run 6 deterministic adversarial & valid agent payloads against the exact Solana Risk Firewall."""
    now = 1_797_200_000
    cases = [
        ("Valid Guarded Collar (2.0x + Hedge)", 200_000_000_000, 26_000_000_000, 1_800, now - 15, 20, False),
        ("Attack 1: Unhedged Perp (Jump-VaR Breach)", 200_000_000_000, 0, 1_800, now - 10, 15, False),
        ("Attack 2: Over-Leverage Agent (4.2x > 3.0x)", 420_000_000_000, 40_000_000_000, 1_800, now - 10, 15, False),
        ("Attack 3: Stale Oracle Feed (+180s > 60s)", 150_000_000_000, 15_000_000_000, 1_800, now - 180, 15, False),
        ("Attack 4: Execution Slippage Spike (120 bps)", 150_000_000_000, 15_000_000_000, 1_800, now - 10, 120, False),
        ("Attack 5: Paused Circuit Breaker Override", 100_000_000_000, 5_000_000_000, 1_800, now - 5, 10, True),
    ]
    rows: list[dict[str, Any]] = []
    for label, perp_n, shares, prob_bps, pub_ts, slip_bps, is_paused in cases:
        v_case = VaultPolicySpec(
            collateral_usdc_e6=vault.collateral_usdc_e6,
            max_leverage_bps=vault.max_leverage_bps,
            max_jump_var_bps=vault.max_jump_var_bps,
            max_hedge_budget_bps=vault.max_hedge_budget_bps,
            max_oracle_staleness_sec=vault.max_oracle_staleness_sec,
            max_slippage_bps=vault.max_slippage_bps,
            jump_shock_bps=vault.jump_shock_bps,
            paused=is_paused,
        )
        res = check_guarded_rebalance(v_case, perp_n, shares, spot_e6, prob_bps, pub_ts, now, slip_bps)
        rows.append(
            {
                "scenario": label,
                "perp_leverage": round(abs(perp_n) / vault.collateral_usdc_e6, 2),
                "hedge_shares_usd": round(shares / 1e6, 0),
                "status": "PASSED" if res.ok else "BLOCKED",
                "error_code": res.error_code,
                "error_name": res.error_name,
                "net_jump_var_pct": round(res.net_tail_loss_bps / 100.0, 2) if res.ok else None,
            }
        )
    return rows


def build_carry_breakeven_matrix(
    vault: VaultPolicySpec,
    spot_e6: int,
    event_prob_bps: int,
    funding_rate_hourly: float,
) -> list[dict[str, Any]]:
    """Compute hedge cost, Jump-VaR protection & funding-carry break-even days across leverage regimes."""
    rows: list[dict[str, Any]] = []
    for lev in (1.5, 2.0, 2.5, 3.0):
        for direction, sign in (("LONG", 1), ("SHORT", -1)):
            notional_e6 = int(round(vault.collateral_usdc_e6 * lev)) * sign
            p = solve_optimal_collar(
                vault=vault,
                target_perp_notional_e6=notional_e6,
                spot_price_e6=spot_e6,
                event_prob_bps=event_prob_bps,
                funding_rate_hourly=funding_rate_hourly,
            )
            signed_daily_carry_pct = (-sign) * funding_rate_hourly * 24.0 * lev * 100.0
            raw_be = p.carry_breakeven_days if p.feasible else None
            be_days = raw_be if (raw_be is not None and math.isfinite(raw_be)) else None
            rows.append(
                {
                    "regime": f"{lev:.1f}x {direction}",
                    "leverage": lev,
                    "direction": direction,
                    "hedge_cost_pct": round(p.hedge_cost_bps / 100.0, 2),
                    "daily_carry_pct": round(signed_daily_carry_pct, 4),
                    "breakeven_days": be_days,
                    "unhedged_jvar_pct": round(p.unhedged_jump_loss_bps / 100.0, 2),
                    "protected_jvar_pct": round(p.protected_jump_loss_bps / 100.0, 2),
                    "feasible": p.feasible,
                    "reason": p.reason,
                }
            )
    return rows


def run_tailcollar_snapshot(
    include_live_feeds: bool = True,
    out_path: Path | None = None,
) -> dict[str, Any]:
    vault = VaultPolicySpec(
        collateral_usdc_e6=100_000_000_000,  # $100,000 USDC reference vault
        max_leverage_bps=30_000,  # 3.00x
        max_jump_var_bps=1_500,  # 15.00% max tail loss
        max_hedge_budget_bps=1_000,  # 10.00% max hedge budget
        max_oracle_staleness_sec=60,
        max_slippage_bps=50,
        jump_shock_bps=1_800,  # 18.00% jump shock
    )

    perps: list[dict[str, Any]] = []
    catalysts: list[dict[str, Any]] = []
    devnet = probe_solana_devnet() if include_live_feeds else None
    pyth_quote = fetch_live_pyth_devnet_quote() if include_live_feeds else None
    pyth_multi_asset = fetch_multi_asset_pyth_devnet_quotes() if include_live_feeds else []

    if include_live_feeds:
        try:
            perps = fetch_live_perp_markets()
        except Exception:
            perps = []
        try:
            catalysts = fetch_live_catalyst_markets(limit=6)
        except Exception:
            catalysts = []

    if not perps:
        perps = [
            {"symbol": "SOL-PERP", "coin": "SOL", "mark_price": 58.0, "funding_hourly": 0.0000125, "funding_8h_bps": 1.0, "funding_apr_pct": 10.95, "volume_24h_usd": 420_000_000.0, "open_interest_usd": 180_000_000.0},
            {"symbol": "BTC-PERP", "coin": "BTC", "mark_price": 68500.0, "funding_hourly": 0.000015, "funding_8h_bps": 1.2, "funding_apr_pct": 13.14, "volume_24h_usd": 1_850_000_000.0, "open_interest_usd": 920_000_000.0},
            {"symbol": "ETH-PERP", "coin": "ETH", "mark_price": 2450.0, "funding_hourly": 0.000010, "funding_8h_bps": 0.8, "funding_apr_pct": 8.76, "volume_24h_usd": 910_000_000.0, "open_interest_usd": 480_000_000.0},
        ]
    if not catalysts:
        catalysts = [
            {"id": "sim-fomc", "slug": "fomc-rate-shock", "question": "Fed surprises with hawkish rate hold / hike at next FOMC?", "polarity": "BEARISH_TAIL", "yes_prob": 0.18, "yes_prob_bps": 1800, "volume_24h_usd": 1_450_000.0},
            {"id": "sim-etf", "slug": "sol-etf-delay", "question": "Macro volatility catalyst triggers 18% crypto drawdown?", "polarity": "BEARISH_TAIL", "yes_prob": 0.22, "yes_prob_bps": 2200, "volume_24h_usd": 820_000.0},
        ]

    # Primary reference collar: 2.5x LONG SOL-PERP paired with a true BEARISH_TAIL catalyst
    sol_perp = next((p for p in perps if p["coin"] == "SOL"), perps[0])
    primary_cat = next((c for c in catalysts if c.get("polarity") == "BEARISH_TAIL"), catalysts[0])
    spot_e6 = int(round(sol_perp["mark_price"] * 1_000_000))

    plan = solve_optimal_collar(
        vault=vault,
        target_perp_notional_e6=250_000_000_000,  # 2.5x long SOL-PERP (within 3.0x cap)
        spot_price_e6=spot_e6,
        event_prob_bps=primary_cat["yes_prob_bps"],
        funding_rate_hourly=sol_perp["funding_hourly"],
    )

    basis_risk_stress = run_basis_risk_stress_grid(
        collateral_usd=100_000.0,
        perp_notional_usd=250_000.0,
        hedge_shares_usd=plan.optimal_shares_e6 / 1e6,
        event_prob=primary_cat["yes_prob"],
        jump_shock_pct=vault.jump_shock_bps / 10_000.0,
        annual_vol=0.65,
        horizon_days=7.0,
        n_paths=10_000,
    )
    rho1 = basis_risk_stress[0]
    mc = {
        "paths": 10_000,
        "leverage": rho1["leverage"],
        "unhedged_var99_pct": rho1["unhedged_var99_pct"],
        "collar_var99_pct": rho1["collar_var99_pct"],
        "unhedged_cvar99_pct": rho1["unhedged_cvar99_pct"],
        "collar_cvar99_pct": rho1["collar_cvar99_pct"],
        "cvar_reduction_pct": rho1["cvar_reduction_pct"],
        "unhedged_liquidation_prob_pct": rho1["unhedged_liq_prob_pct"],
        "collar_liquidation_prob_pct": rho1["collar_liq_prob_pct"],
    }

    payoff = build_payoff_curve(
        collateral_usd=100_000.0,
        perp_notional_usd=250_000.0,
        hedge_shares_usd=plan.optimal_shares_e6 / 1e6,
        event_prob=primary_cat["yes_prob"],
    )

    # Pair each live perp strictly OPPOSITE to the catalyst's directional polarity
    # (BEARISH_TAIL protects LONG perp; BULLISH_TAIL protects SHORT perp — never double-down!)
    live_collars: list[dict[str, Any]] = []
    for i, perp in enumerate(perps):
        cat = catalysts[i % len(catalysts)]
        polarity = cat.get("polarity", "BEARISH_TAIL")
        notional = 200_000_000_000 if polarity == "BEARISH_TAIL" else -200_000_000_000
        # Signed carry APR earned by THIS perp direction (shorts receive +funding, longs receive -funding)
        signed_carry_apr = round(-perp["funding_apr_pct"] if notional > 0 else perp["funding_apr_pct"], 2)
        p_plan = solve_optimal_collar(
            vault=vault,
            target_perp_notional_e6=notional,
            spot_price_e6=int(round(perp["mark_price"] * 1_000_000)),
            event_prob_bps=cat["yes_prob_bps"],
            funding_rate_hourly=perp["funding_hourly"],
        )
        live_collars.append(
            {
                "symbol": perp["symbol"],
                "coin": perp["coin"],
                "direction": "LONG + PUT-EVENT" if notional > 0 else "SHORT + CALL-EVENT",
                "polarity": polarity,
                "mark_price": perp["mark_price"],
                "funding_apr_pct": perp["funding_apr_pct"],
                "signed_carry_apr_pct": signed_carry_apr,
                "catalyst_question": cat["question"],
                "catalyst_prob_pct": round(cat["yes_prob"] * 100.0, 1),
                "optimal_shares_usd": round(p_plan.optimal_shares_e6 / 1e6, 0),
                "hedge_cost_pct": round(p_plan.hedge_cost_bps / 100.0, 2),
                "unhedged_jvar_pct": round(p_plan.unhedged_jump_loss_bps / 100.0, 2),
                "protected_jvar_pct": round(p_plan.protected_jump_loss_bps / 100.0, 2),
                "carry_breakeven_days": p_plan.carry_breakeven_days,
                "firewall_ok": p_plan.feasible,
                "firewall_reason": p_plan.reason,
            }
        )

    firewall_matrix = run_adversarial_firewall_matrix(vault, spot_e6)
    carry_breakeven = build_carry_breakeven_matrix(
        vault=vault,
        spot_e6=spot_e6,
        event_prob_bps=primary_cat["yes_prob_bps"],
        funding_rate_hourly=sol_perp["funding_hourly"],
    )

    # v0.3.0 Multi-Catalyst Diversified Basket + Consistent Gaussian-Copula Calibration & Equal-Budget MC + Drift v2 CPI
    copula_rho_jump = 0.78
    copula_rho_inter = 0.45
    bearish_cats = [c for c in catalysts if c.get("polarity") == "BEARISH_TAIL"]
    basket_candidates: list[dict[str, Any]] = []
    for c in bearish_cats[:3]:
        basket_candidates.append({
            "question": c["question"],
            "source": "Polymarket Live",
            "yes_prob": c["yes_prob"],
            "yes_prob_bps": c["yes_prob_bps"],
            "rho_to_jump": copula_rho_jump,
        })
    fallback_basket = [
        {"question": "Fed hawkish rate hold / hike at next FOMC?", "source": "Stress Fallback", "yes_prob": 0.16, "yes_prob_bps": 1600, "rho_to_jump": copula_rho_jump},
        {"question": "Crypto macro drawdown / BTC below stress level?", "source": "Stress Fallback", "yes_prob": 0.14, "yes_prob_bps": 1400, "rho_to_jump": copula_rho_jump},
        {"question": "Global tariff / CPI surprise shock triggers risk-off?", "source": "Stress Fallback", "yes_prob": 0.12, "yes_prob_bps": 1200, "rho_to_jump": copula_rho_jump},
    ]
    while len(basket_candidates) < 3:
        basket_candidates.append(fallback_basket[len(basket_candidates)])

    basket_spec = BasketPolicySpec(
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
    basket_plan = solve_optimal_basket_collar(
        basket=basket_spec,
        target_perp_notional_e6=200_000_000_000,
        spot_price_e6=spot_e6,
        candidates=basket_candidates,
        p_jump=0.18,
    )
    copula_legs = [(leg["shares_usd"], leg["prob_pct"] / 100.0) for leg in basket_plan["legs"]] or [
        (20_000.0, 0.16),
        (19_000.0, 0.14),
        (17_000.0, 0.12),
    ]
    # Apples-to-apples EQUAL-BUDGET comparison: spend exact same upfront USD budget on 1 catalyst vs 3-leg basket!
    basket_budget_usd = sum(s * p for s, p in copula_legs)
    lead_prob = copula_legs[0][1]
    equal_budget_single_shares = basket_budget_usd / max(lead_prob, 1e-4)
    copula_mc = run_multi_catalyst_copula_mc(
        collateral_usd=100_000.0,
        perp_notional_usd=200_000.0,
        single_leg_shares_usd=equal_budget_single_shares,
        single_leg_prob=lead_prob,
        basket_legs=copula_legs,
        p_jump=0.18,
        rho_jump_catalyst=copula_rho_jump,
        rho_inter_catalyst=copula_rho_inter,
        jump_shock_pct=0.18,
        n_paths=10_000,
    )
    now_ts = int(time.time())
    drift_order = build_guarded_drift_order(
        target_perp_notional_e6=200_000_000_000,
        spot_price_e6=spot_e6,
        quoted_slippage_bps=20,
        market_index=0,
        user_order_id=1,
        current_unix_ts=now_ts,
        max_oracle_staleness_sec=60,
    )

    snapshot: dict[str, Any] = {
        "release_version": "1.0.0",
        "generated_at": int(time.time()),
        "solana_devnet": {
            "rpc_url": devnet.rpc_url if devnet else "https://api.devnet.solana.com",
            "slot": devnet.slot if devnet else 0,
            "reachable": devnet.reachable if devnet else False,
            "program_id": devnet.program_id if devnet else "PENDING_DEVNET_DEPLOY",
            "demo_vault_pda": devnet.demo_vault_pda if devnet else "",
            "deploy_sig": devnet.deploy_sig if devnet else "",
            "rebalance_sig": devnet.rebalance_sig if devnet else "",
            "pyth_rebalance_sig": devnet.pyth_rebalance_sig if devnet else "",
            "settle_sig": devnet.settle_sig if devnet else "",
            "basket_pda": devnet.basket_pda if devnet else "",
            "basket_init_sig": devnet.basket_init_sig if devnet else "",
            "basket_rebalance_sig": devnet.basket_rebalance_sig if devnet else "",
            "basket_settle_sig": devnet.basket_settle_sig if devnet else "",
        },
        "pyth_oracle": pyth_quote
        or {
            "reachable": False,
            "account": "7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE",
            "owner": "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ",
            "spot_price_usd": sol_perp["mark_price"],
            "conf_bps": 3,
        },
        "vault_policy": {
            "collateral_usd": 100_000,
            "max_leverage": 3.0,
            "max_jump_var_pct": 15.0,
            "max_hedge_budget_pct": 10.0,
            "max_oracle_staleness_sec": 60,
            "max_slippage_bps": 50,
            "jump_shock_pct": 18.0,
        },
        "primary_benchmark": {
            "symbol": sol_perp["symbol"],
            "mark_price": sol_perp["mark_price"],
            "catalyst_question": primary_cat["question"],
            "catalyst_prob_pct": round(primary_cat["yes_prob"] * 100.0, 2),
            "optimal_shares_usd": round(plan.optimal_shares_e6 / 1e6, 2),
            "hedge_cost_usd": round(plan.hedge_cost_e6 / 1e6, 2),
            "hedge_cost_pct": round(plan.hedge_cost_bps / 100.0, 2),
            "unhedged_jump_var_pct": round(plan.unhedged_jump_loss_bps / 100.0, 2),
            "protected_jump_var_pct": round(plan.protected_jump_loss_bps / 100.0, 2),
            "firewall_status": plan.reason,
            "monte_carlo": mc,
            "payoff_curve": payoff,
        },
        "live_perps": perps,
        "live_catalysts": catalysts,
        "live_collars": live_collars,
        "basis_risk_stress": basis_risk_stress,
        "firewall_matrix": firewall_matrix,
        "pyth_multi_asset_matrix": pyth_multi_asset,
        "carry_breakeven_matrix": carry_breakeven,
        "multi_catalyst_basket": {
            "policy": {
                "max_single_leg_pct": 55.0,
                "max_legs": 3,
                "drift_market_index": 0,
                "drift_program_id": DRIFT_PROGRAM_ID,
            },
            "plan": {k: v for k, v in basket_plan.items() if k != "firewall"},
            "copula_mc": copula_mc,
            "drift_cpi_preview": {
                "program_id": DRIFT_PROGRAM_ID,
                "instruction": "place_perp_order",
                "discriminator_hex": "45a15dca787e4cb9",
                "market": "SOL-PERP (index 0)",
                "direction": "LONG",
                "order_type": "Limit + max_ts (bit_flags=0x00)",
                "base_asset_amount": drift_order.base_asset_amount,
                "base_asset_sol": round(drift_order.base_asset_amount / 1e9, 4),
                "limit_price_usd": round(drift_order.price / 1e6, 4),
                "slippage_cap_bps": 20,
                "max_ts": drift_order.max_ts,
                "ix_len": drift_order.ix_len,
                "ix_data_hex": drift_order.ix_data_hex,
            },
        },
    }

    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")

    return snapshot


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TailCollar Jump-VaR & Solana Firewall benchmark")
    parser.add_argument("--live", action="store_true", help="Fetch live Hyperliquid/Polymarket/Solana Devnet data")
    parser.add_argument("--out", type=str, default="", help="Optional path to export JSON snapshot")
    args = parser.parse_args()

    snap = run_tailcollar_snapshot(
        include_live_feeds=args.live,
        out_path=Path(args.out) if args.out else None,
    )
    mc = snap["primary_benchmark"]["monte_carlo"]
    print(f"\n=== TailCollar 10,000-Path Jump-Diffusion Monte Carlo ({mc['leverage']:.1f}x Perp + Event Collar) ===")
    print(
        f"Unhedged CVaR(99%): {mc['unhedged_cvar99_pct']:.2f}% -> TailCollar CVaR(99%): {mc['collar_cvar99_pct']:.2f}% "
        f"(Reduction: {mc['cvar_reduction_pct']:.1f}%)"
    )
    print(
        f"Liquidation Prob:   {mc['unhedged_liquidation_prob_pct']:.2f}% -> {mc['collar_liquidation_prob_pct']:.2f}%"
    )
    print("\n=== On-Chain Solana Risk Firewall Matrix ===")
    for row in snap["firewall_matrix"]:
        print(f"  [{row['status']:<7}] {row['scenario']:<46} -> {row['error_name']} ({row['error_code']})")
    dev = snap["solana_devnet"]
    if dev["slot"] > 0:
        print(f"\nSolana Devnet slot: #{dev['slot']} | Program: {dev['program_id']}")


if __name__ == "__main__":
    main()
