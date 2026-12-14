//! Overflow-safe pure integer (u128) Risk Firewall & Jump-VaR invariants for TailCollar.
//!
//! Zero floating-point arithmetic: guarantees bit-identical deterministic enforcement
//! on-chain (Solana SBF) and in off-chain Python/TypeScript simulators.

use crate::error::TailCollarError;
use crate::state::VaultPolicy;

pub const BPS_DENOM: u128 = 10_000;
pub const MAX_ALLOWED_LEVERAGE_BPS: u32 = 100_000; // 10.00x absolute protocol ceiling
pub const MAX_ALLOWED_JUMP_VAR_BPS: u16 = 5_000; // 50.00% ceiling
pub const MAX_ALLOWED_HEDGE_BUDGET_BPS: u16 = 2_500; // 25.00% ceiling
pub const MAX_ALLOWED_JUMP_SHOCK_BPS: u16 = 8_000; // 80.00% shock ceiling
pub const MAX_ALLOWED_STALENESS_SEC: u32 = 3_600; // 1 hour max staleness policy
pub const MAX_ALLOWED_SLIPPAGE_BPS: u16 = 500; // 5.00% ceiling

/// Risk evaluation summary returned after passing all on-chain firewall checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedRiskCheck {
    pub leverage_bps: u64,
    pub hedge_cost_e6: u64,
    pub perp_jump_loss_e6: u64,
    pub hedge_net_payout_e6: u64,
    pub net_tail_loss_e6: u64,
    pub net_tail_loss_bps: u64,
}

/// Validate vault policy bounds on initialization or policy update.
pub fn validate_policy_params(
    max_leverage_bps: u32,
    max_jump_var_bps: u16,
    max_hedge_budget_bps: u16,
    max_oracle_staleness_sec: u32,
    max_slippage_bps: u16,
    jump_shock_bps: u16,
) -> Result<(), TailCollarError> {
    if max_leverage_bps == 0 || max_leverage_bps > MAX_ALLOWED_LEVERAGE_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    if max_jump_var_bps == 0 || max_jump_var_bps > MAX_ALLOWED_JUMP_VAR_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    if max_hedge_budget_bps == 0 || max_hedge_budget_bps > MAX_ALLOWED_HEDGE_BUDGET_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    if max_oracle_staleness_sec == 0 || max_oracle_staleness_sec > MAX_ALLOWED_STALENESS_SEC {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    if max_slippage_bps == 0 || max_slippage_bps > MAX_ALLOWED_SLIPPAGE_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    if jump_shock_bps == 0 || jump_shock_bps > MAX_ALLOWED_JUMP_SHOCK_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    Ok(())
}

/// Evaluate all deterministic Risk Firewall invariants before opening an Event-Collar epoch.
#[allow(clippy::too_many_arguments)]
pub fn check_oracle_freshness_with_skew(
    oracle_publish_ts: i64,
    current_unix_ts: i64,
    max_staleness_sec: u32,
    max_future_skew_sec: i64,
) -> Result<(), TailCollarError> {
    if oracle_publish_ts <= 0 || current_unix_ts <= 0 {
        return Err(TailCollarError::StaleOracleTimestamp);
    }
    let max_allowed_ts = current_unix_ts
        .checked_add(max_future_skew_sec.max(0))
        .ok_or(TailCollarError::MathOverflow)?;
    if oracle_publish_ts > max_allowed_ts {
        return Err(TailCollarError::FutureOracleTimestamp);
    }
    if oracle_publish_ts < current_unix_ts {
        let age = current_unix_ts
            .checked_sub(oracle_publish_ts)
            .ok_or(TailCollarError::MathOverflow)?;
        if age > i64::from(max_staleness_sec) {
            return Err(TailCollarError::StaleOracleTimestamp);
        }
    }
    Ok(())
}

pub fn check_oracle_freshness(
    oracle_publish_ts: i64,
    current_unix_ts: i64,
    max_staleness_sec: u32,
) -> Result<(), TailCollarError> {
    check_oracle_freshness_with_skew(oracle_publish_ts, current_unix_ts, max_staleness_sec, 0)
}

#[allow(clippy::too_many_arguments)]
pub fn check_guarded_rebalance_with_skew(
    vault: &VaultPolicy,
    target_perp_notional_e6: i64,
    target_hedge_shares_e6: u64,
    spot_price_e6: u64,
    event_prob_bps: u16,
    oracle_publish_ts: i64,
    current_unix_ts: i64,
    quoted_slippage_bps: u16,
    max_future_skew_sec: i64,
) -> Result<GuardedRiskCheck, TailCollarError> {
    if vault.paused {
        return Err(TailCollarError::VaultPaused);
    }
    if vault.has_open_position() {
        return Err(TailCollarError::EpochNotSettled);
    }
    if vault.collateral_usdc_e6 == 0 {
        return Err(TailCollarError::ZeroCollateral);
    }
    if spot_price_e6 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    if event_prob_bps == 0 || event_prob_bps >= 10_000 {
        return Err(TailCollarError::InvalidEventProbability);
    }
    check_oracle_freshness_with_skew(
        oracle_publish_ts,
        current_unix_ts,
        vault.max_oracle_staleness_sec,
        max_future_skew_sec,
    )?;
    if quoted_slippage_bps > vault.max_slippage_bps {
        return Err(TailCollarError::SlippageLimitExceeded);
    }

    let coll = u128::from(vault.collateral_usdc_e6);
    let abs_notional = u128::from(target_perp_notional_e6.unsigned_abs());

    // 1. Leverage cap: abs_notional <= floor(collateral * max_leverage_bps / 10_000)
    let max_notional = coll
        .checked_mul(u128::from(vault.max_leverage_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;
    if abs_notional > max_notional {
        return Err(TailCollarError::LeverageLimitExceeded);
    }
    let leverage_bps = abs_notional
        .checked_mul(BPS_DENOM)
        .ok_or(TailCollarError::MathOverflow)?
        / coll;

    // 2. Binary event-hedge premium (ceiling division so cost is never rounded down)
    let shares = u128::from(target_hedge_shares_e6);
    let prob = u128::from(event_prob_bps);
    let hedge_cost = shares
        .checked_mul(prob)
        .ok_or(TailCollarError::MathOverflow)?
        .checked_add(BPS_DENOM - 1)
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;

    let max_hedge_cost = coll
        .checked_mul(u128::from(vault.max_hedge_budget_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;
    if hedge_cost > max_hedge_cost {
        return Err(TailCollarError::HedgeBudgetExceeded);
    }

    // 3. Jump-VaR Conservation Law:
    //    If adverse binary event occurs, perp loses `ceil(|N| * jump_shock_bps / 10_000)`,
    //    while binary prediction-market shares pay `shares` minus upfront `hedge_cost`.
    //    Net residual tail loss must NOT exceed `floor(collateral * max_jump_var_bps / 10_000)`.
    let perp_jump_loss = abs_notional
        .checked_mul(u128::from(vault.jump_shock_bps))
        .ok_or(TailCollarError::MathOverflow)?
        .checked_add(BPS_DENOM - 1)
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;

    let hedge_net_payout = shares.saturating_sub(hedge_cost);
    let net_tail_loss = perp_jump_loss.saturating_sub(hedge_net_payout);
    let max_tail_loss = coll
        .checked_mul(u128::from(vault.max_jump_var_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;

    if net_tail_loss > max_tail_loss {
        return Err(TailCollarError::JumpVarLimitExceeded);
    }

    let net_tail_loss_bps = net_tail_loss
        .checked_mul(BPS_DENOM)
        .ok_or(TailCollarError::MathOverflow)?
        / coll;

    Ok(GuardedRiskCheck {
        leverage_bps: u64::try_from(leverage_bps).map_err(|_| TailCollarError::MathOverflow)?,
        hedge_cost_e6: u64::try_from(hedge_cost).map_err(|_| TailCollarError::MathOverflow)?,
        perp_jump_loss_e6: u64::try_from(perp_jump_loss).map_err(|_| TailCollarError::MathOverflow)?,
        hedge_net_payout_e6: u64::try_from(hedge_net_payout).map_err(|_| TailCollarError::MathOverflow)?,
        net_tail_loss_e6: u64::try_from(net_tail_loss).map_err(|_| TailCollarError::MathOverflow)?,
        net_tail_loss_bps: u64::try_from(net_tail_loss_bps).map_err(|_| TailCollarError::MathOverflow)?,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn check_guarded_rebalance(
    vault: &VaultPolicy,
    target_perp_notional_e6: i64,
    target_hedge_shares_e6: u64,
    spot_price_e6: u64,
    event_prob_bps: u16,
    oracle_publish_ts: i64,
    current_unix_ts: i64,
    quoted_slippage_bps: u16,
) -> Result<GuardedRiskCheck, TailCollarError> {
    check_guarded_rebalance_with_skew(
        vault,
        target_perp_notional_e6,
        target_hedge_shares_e6,
        spot_price_e6,
        event_prob_bps,
        oracle_publish_ts,
        current_unix_ts,
        quoted_slippage_bps,
        0,
    )
}

/// Settle an active epoch's realized perpetual PnL + binary prediction-market hedge payoff.
/// Non-recourse: collateral saturates at 0 (never underflows).
pub fn settle_epoch_collateral(
    vault: &VaultPolicy,
    realized_spot_e6: u64,
    event_occurred: bool,
) -> Result<u64, TailCollarError> {
    if !vault.has_open_position() {
        return Err(TailCollarError::NoActivePosition);
    }
    if realized_spot_e6 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    let mut equity: i128 = i128::from(vault.collateral_usdc_e6);

    // Perpetual mark-to-market PnL: notional * (realized_spot - entry_spot) / entry_spot
    if vault.perp_notional_e6 != 0 && vault.last_spot_e6 > 0 {
        let spot_diff = i128::from(realized_spot_e6) - i128::from(vault.last_spot_e6);
        let perp_pnl = i128::from(vault.perp_notional_e6)
            .checked_mul(spot_diff)
            .ok_or(TailCollarError::MathOverflow)?
            / i128::from(vault.last_spot_e6);
        equity = equity.checked_add(perp_pnl).ok_or(TailCollarError::MathOverflow)?;
    }

    // Binary prediction-market hedge PnL:
    // - If event_occurred: +shares - cost
    // - Else: -cost
    if vault.event_hedge_shares_e6 > 0 && vault.hedge_entry_prob_bps > 0 {
        let shares = u128::from(vault.event_hedge_shares_e6);
        let cost = shares
            .checked_mul(u128::from(vault.hedge_entry_prob_bps))
            .ok_or(TailCollarError::MathOverflow)?
            .checked_add(BPS_DENOM - 1)
            .ok_or(TailCollarError::MathOverflow)?
            / BPS_DENOM;
        let hedge_pnl: i128 = if event_occurred {
            i128::try_from(shares.saturating_sub(cost)).map_err(|_| TailCollarError::MathOverflow)?
        } else {
            -i128::try_from(cost).map_err(|_| TailCollarError::MathOverflow)?
        };
        equity = equity.checked_add(hedge_pnl).ok_or(TailCollarError::MathOverflow)?;
    }

    if equity <= 0 {
        Ok(0)
    } else {
        u64::try_from(equity).map_err(|_| TailCollarError::MathOverflow)
    }
}
