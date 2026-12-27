//! Multi-Catalyst Event-Collar Basket PDA state & pure u128 Basis-Adjusted Jump-VaR Firewall (v0.3.0).
//!
//! Solves single-catalyst basis risk (`P(Jump=1, Event=0)`) on-chain by allowing up to 3 correlated
//! prediction-market legs with:
//! 1. Calibrated conditional coverage weights (`coverage_weight_bps = P(E_i=1 | J=1)`), requiring
//!    strictly positive expected tail yield (`coverage_weight_bps > event_prob_bps`) and enforcing
//!    exact algebraic tail conservation (`perp_jump_loss + total_hedge_cost - effective_gross_payout`).
//! 2. Unconditional single-leg concentration caps (`max_single_leg_bps`) enforced on BOTH raw
//!    `shares_e6` AND basis-adjusted `effective_gross_payout` whenever `total_shares > 0`
//!    (closing both 1-leg bypass and dummy-leg dilution attacks).
//! 3. Exact bitmask multi-leg settlement (`outcomes_mask`) with non-recourse zero floor.

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::pubkey::Pubkey;

use crate::error::TailCollarError;
use crate::risk::{check_oracle_freshness_with_skew, validate_policy_params, BPS_DENOM};

pub const BASKET_SEED: &[u8] = b"tailcollar_basket";
pub const BASKET_DISCRIMINATOR: [u8; 8] = *b"TCLRBKT3";
pub const MAX_BASKET_LEGS: usize = 3;
/// Minimum legal single-leg concentration cap (50.00% ensures 2-leg baskets are always feasible).
pub const MIN_ALLOWED_SINGLE_LEG_BPS: u16 = 5_000;

/// On-chain stored binary catalyst hedge leg (16 bytes Borsh).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatalystLeg {
    /// Binary prediction-market shares (1e6 USDC payout if catalyst resolves YES).
    pub shares_e6: u64,
    /// Entry YES probability in bps (`1..=9999` when active, `0` when unused slot).
    pub entry_prob_bps: u16,
    /// Calibrated conservative conditional coverage weight `P(E_i=1 | Jump=1)` in bps (`entry_prob_bps+1..=10_000`).
    pub coverage_weight_bps: u16,
    /// Reserved for alignment/future metadata (must be 0).
    pub reserved: u32,
}

/// Compact instruction input for one binary catalyst leg (12 bytes Borsh).
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalystLegInput {
    pub shares_e6: u64,
    pub event_prob_bps: u16,
    pub coverage_weight_bps: u16,
}

/// Deterministic on-chain Multi-Catalyst Basket PDA state (fixed 297 bytes).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct BasketPolicy {
    pub discriminator: [u8; 8],
    pub authority: Pubkey,
    pub keeper: Pubkey,
    pub oracle_authority: Pubkey,
    pub basket_id: u64,
    pub collateral_usdc_e6: u64,
    pub perp_notional_e6: i64,
    pub active_leg_count: u8,
    pub legs: [CatalystLeg; MAX_BASKET_LEGS],
    pub max_leverage_bps: u32,
    pub max_jump_var_bps: u16,
    pub max_hedge_budget_bps: u16,
    /// Maximum share of total basket notional & effective payout allowed in any single catalyst (bps, 5000..=10000).
    pub max_single_leg_bps: u16,
    pub max_oracle_staleness_sec: u32,
    pub max_slippage_bps: u16,
    pub jump_shock_bps: u16,
    /// Target Drift Protocol v2 Perp market index (0 = SOL-PERP, 1 = BTC-PERP, 2 = ETH-PERP).
    pub drift_market_index: u16,
    /// Pinned Drift Protocol v2 `User` account pubkey (all-zero = dry-run/non-CPI only; non-zero = enforced on CPI).
    pub drift_user: Pubkey,
    pub last_spot_e6: u64,
    pub last_rebalance_ts: i64,
    pub paused: bool,
    pub rebalance_count: u64,
    pub settled_epochs: u64,
    /// Pinned Pyth Receiver price feed ID (must be non-zero for Pyth-pinned baskets).
    pub pyth_feed_id: [u8; 32],
    /// Pinned max Pyth confidence width in bps (1..=500).
    pub max_pyth_conf_bps: u16,
    pub bump: u8,
}

impl BasketPolicy {
    /// Fixed serialized byte length for deterministic Solana rent allocation (297 bytes).
    pub const LEN: usize = 8
        + 32
        + 32
        + 32
        + 8
        + 8
        + 8
        + 1
        + (MAX_BASKET_LEGS * 16)
        + 4
        + 2
        + 2
        + 2
        + 4
        + 2
        + 2
        + 2
        + 32
        + 8
        + 8
        + 1
        + 8
        + 8
        + 32
        + 2
        + 1;

    pub fn has_open_position(&self) -> bool {
        self.perp_notional_e6 != 0 || self.active_leg_count > 0
    }

    pub fn derive_pda(program_id: &Pubkey, authority: &Pubkey, basket_id: u64) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[BASKET_SEED, authority.as_ref(), &basket_id.to_le_bytes()],
            program_id,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedBasketRiskCheck {
    pub leverage_bps: u64,
    pub total_shares_e6: u64,
    pub total_hedge_cost_e6: u64,
    pub effective_gross_payout_e6: u64,
    pub perp_jump_loss_e6: u64,
    pub net_tail_loss_e6: u64,
    pub net_tail_loss_bps: u64,
    pub max_leg_concentration_bps: u16,
}

#[allow(clippy::too_many_arguments)]
pub fn validate_basket_policy_params(
    max_leverage_bps: u32,
    max_jump_var_bps: u16,
    max_hedge_budget_bps: u16,
    max_single_leg_bps: u16,
    max_oracle_staleness_sec: u32,
    max_slippage_bps: u16,
    jump_shock_bps: u16,
) -> Result<(), TailCollarError> {
    validate_policy_params(
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
    )?;
    if !(MIN_ALLOWED_SINGLE_LEG_BPS..=10_000).contains(&max_single_leg_bps) {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    Ok(())
}

/// Pure u128 Multi-Catalyst Basis-Adjusted Risk Firewall.
#[allow(clippy::too_many_arguments)]
pub fn check_guarded_basket_rebalance_with_skew(
    basket: &BasketPolicy,
    target_perp_notional_e6: i64,
    legs: &[CatalystLegInput],
    spot_price_e6: u64,
    oracle_publish_ts: i64,
    current_unix_ts: i64,
    quoted_slippage_bps: u16,
    max_future_skew_sec: i64,
) -> Result<GuardedBasketRiskCheck, TailCollarError> {
    if basket.paused {
        return Err(TailCollarError::VaultPaused);
    }
    if basket.has_open_position() {
        return Err(TailCollarError::EpochNotSettled);
    }
    if basket.collateral_usdc_e6 == 0 {
        return Err(TailCollarError::ZeroCollateral);
    }
    if spot_price_e6 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    if target_perp_notional_e6 == 0 && legs.is_empty() {
        return Err(TailCollarError::InvalidBasketParams);
    }
    if legs.len() > MAX_BASKET_LEGS {
        return Err(TailCollarError::InvalidBasketParams);
    }
    check_oracle_freshness_with_skew(
        oracle_publish_ts,
        current_unix_ts,
        basket.max_oracle_staleness_sec,
        max_future_skew_sec,
    )?;
    // Enforce monotonic cross-epoch Pyth watermark: never reopen an epoch with a quote older than prior settlement
    if basket.last_rebalance_ts > 0 && oracle_publish_ts < basket.last_rebalance_ts {
        return Err(TailCollarError::StaleOracleTimestamp);
    }
    if quoted_slippage_bps > basket.max_slippage_bps {
        return Err(TailCollarError::SlippageLimitExceeded);
    }

    let coll = u128::from(basket.collateral_usdc_e6);
    let abs_notional = u128::from(target_perp_notional_e6.unsigned_abs());

    // 1. Leverage cap
    let max_notional = coll
        .checked_mul(u128::from(basket.max_leverage_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;
    if abs_notional > max_notional {
        return Err(TailCollarError::LeverageLimitExceeded);
    }
    let leverage_bps = abs_notional
        .checked_mul(BPS_DENOM)
        .ok_or(TailCollarError::MathOverflow)?
        / coll;

    // 2. Aggregate leg shares, ceiling-rounded upfront premium, and conservative floor-rounded effective payout
    let mut total_shares: u128 = 0;
    let mut total_hedge_cost: u128 = 0;
    let mut effective_gross_payout: u128 = 0;
    let mut max_leg_shares: u128 = 0;
    let mut max_leg_eff_gross: u128 = 0;

    for leg in legs {
        if leg.shares_e6 == 0 {
            return Err(TailCollarError::InvalidBasketParams);
        }
        if leg.event_prob_bps == 0 || leg.event_prob_bps >= 10_000 {
            return Err(TailCollarError::InvalidEventProbability);
        }
        // Reject zero/negative-yield junk legs (blocks dummy-leg concentration dilution & negative-yield drag)
        if leg.coverage_weight_bps > 10_000 || leg.coverage_weight_bps <= leg.event_prob_bps {
            return Err(TailCollarError::InvalidBasketParams);
        }
        let s = u128::from(leg.shares_e6);
        let p = u128::from(leg.event_prob_bps);
        let w = u128::from(leg.coverage_weight_bps);

        let leg_cost = s
            .checked_mul(p)
            .ok_or(TailCollarError::MathOverflow)?
            .checked_add(BPS_DENOM - 1)
            .ok_or(TailCollarError::MathOverflow)?
            / BPS_DENOM;
        // Conservative floor division on basis-adjusted gross payout under adverse jump
        let leg_eff_gross = s
            .checked_mul(w)
            .ok_or(TailCollarError::MathOverflow)?
            / BPS_DENOM;

        total_shares = total_shares
            .checked_add(s)
            .ok_or(TailCollarError::MathOverflow)?;
        total_hedge_cost = total_hedge_cost
            .checked_add(leg_cost)
            .ok_or(TailCollarError::MathOverflow)?;
        effective_gross_payout = effective_gross_payout
            .checked_add(leg_eff_gross)
            .ok_or(TailCollarError::MathOverflow)?;
        if s > max_leg_shares {
            max_leg_shares = s;
        }
        if leg_eff_gross > max_leg_eff_gross {
            max_leg_eff_gross = leg_eff_gross;
        }
    }

    // 3. Total hedge budget cap
    let max_hedge_cost = coll
        .checked_mul(u128::from(basket.max_hedge_budget_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;
    if total_hedge_cost > max_hedge_cost {
        return Err(TailCollarError::HedgeBudgetExceeded);
    }

    // 4. Unconditional diversification cap whenever any catalyst legs are present:
    //    Enforced on BOTH raw shares AND basis-adjusted effective gross payout (prevents 1-leg & dummy-leg bypasses!)
    let mut max_conc_bps: u16 = 0;
    if total_shares > 0 {
        let cap = u128::from(basket.max_single_leg_bps);
        let shares_lhs = max_leg_shares
            .checked_mul(BPS_DENOM)
            .ok_or(TailCollarError::MathOverflow)?;
        let shares_rhs = total_shares
            .checked_mul(cap)
            .ok_or(TailCollarError::MathOverflow)?;
        if shares_lhs > shares_rhs {
            return Err(TailCollarError::LegConcentrationExceeded);
        }
        let shares_conc = shares_lhs
            .checked_add(total_shares - 1)
            .ok_or(TailCollarError::MathOverflow)?
            / total_shares;

        let mut eff_conc: u128 = 0;
        if effective_gross_payout > 0 {
            let eff_lhs = max_leg_eff_gross
                .checked_mul(BPS_DENOM)
                .ok_or(TailCollarError::MathOverflow)?;
            let eff_rhs = effective_gross_payout
                .checked_mul(cap)
                .ok_or(TailCollarError::MathOverflow)?;
            if eff_lhs > eff_rhs {
                return Err(TailCollarError::LegConcentrationExceeded);
            }
            eff_conc = eff_lhs
                .checked_add(effective_gross_payout - 1)
                .ok_or(TailCollarError::MathOverflow)?
                / effective_gross_payout;
        }
        max_conc_bps = u16::try_from(shares_conc.max(eff_conc))
            .map_err(|_| TailCollarError::MathOverflow)?;
    }

    // 5. Exact Basis-Adjusted Multi-Catalyst Jump-VaR Conservation Law:
    //    net_tail_loss = max(0, perp_jump_loss + total_hedge_cost - effective_gross_payout) <= max_tail_loss
    //    (never discards net premium drag if effective_gross_payout < total_hedge_cost!)
    let perp_jump_loss = abs_notional
        .checked_mul(u128::from(basket.jump_shock_bps))
        .ok_or(TailCollarError::MathOverflow)?
        .checked_add(BPS_DENOM - 1)
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;

    let net_tail_loss = perp_jump_loss
        .checked_add(total_hedge_cost)
        .ok_or(TailCollarError::MathOverflow)?
        .saturating_sub(effective_gross_payout);
    let max_tail_loss = coll
        .checked_mul(u128::from(basket.max_jump_var_bps))
        .ok_or(TailCollarError::MathOverflow)?
        / BPS_DENOM;
    if net_tail_loss > max_tail_loss {
        return Err(TailCollarError::JumpVarLimitExceeded);
    }

    let net_tail_loss_bps = net_tail_loss
        .checked_mul(BPS_DENOM)
        .ok_or(TailCollarError::MathOverflow)?
        / coll;

    Ok(GuardedBasketRiskCheck {
        leverage_bps: u64::try_from(leverage_bps).map_err(|_| TailCollarError::MathOverflow)?,
        total_shares_e6: u64::try_from(total_shares).map_err(|_| TailCollarError::MathOverflow)?,
        total_hedge_cost_e6: u64::try_from(total_hedge_cost)
            .map_err(|_| TailCollarError::MathOverflow)?,
        effective_gross_payout_e6: u64::try_from(effective_gross_payout)
            .map_err(|_| TailCollarError::MathOverflow)?,
        perp_jump_loss_e6: u64::try_from(perp_jump_loss)
            .map_err(|_| TailCollarError::MathOverflow)?,
        net_tail_loss_e6: u64::try_from(net_tail_loss)
            .map_err(|_| TailCollarError::MathOverflow)?,
        net_tail_loss_bps: u64::try_from(net_tail_loss_bps)
            .map_err(|_| TailCollarError::MathOverflow)?,
        max_leg_concentration_bps: max_conc_bps,
    })
}

/// Settle an active Multi-Catalyst Basket epoch's perp PnL + every active leg's binary payoff.
/// `outcomes_mask`: bit `i` = 1 iff catalyst leg `i` resolved YES; unused high bits MUST be 0.
pub fn settle_basket_epoch_collateral(
    basket: &BasketPolicy,
    realized_spot_e6: u64,
    outcomes_mask: u8,
) -> Result<u64, TailCollarError> {
    if !basket.has_open_position() {
        return Err(TailCollarError::NoActivePosition);
    }
    if realized_spot_e6 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    let n_legs = usize::from(basket.active_leg_count);
    if n_legs > MAX_BASKET_LEGS {
        return Err(TailCollarError::InvalidBasketParams);
    }
    let valid_mask_limit = 1u8 << n_legs;
    if outcomes_mask >= valid_mask_limit {
        return Err(TailCollarError::InvalidBasketParams);
    }

    let mut equity: i128 = i128::from(basket.collateral_usdc_e6);
    if basket.perp_notional_e6 != 0 && basket.last_spot_e6 > 0 {
        let spot_diff = i128::from(realized_spot_e6) - i128::from(basket.last_spot_e6);
        let perp_pnl = i128::from(basket.perp_notional_e6)
            .checked_mul(spot_diff)
            .ok_or(TailCollarError::MathOverflow)?
            / i128::from(basket.last_spot_e6);
        equity = equity
            .checked_add(perp_pnl)
            .ok_or(TailCollarError::MathOverflow)?;
    }

    for i in 0..n_legs {
        let leg = basket.legs[i];
        if leg.shares_e6 > 0 && leg.entry_prob_bps > 0 {
            let cost_u128 = u128::from(leg.shares_e6)
                .checked_mul(u128::from(leg.entry_prob_bps))
                .ok_or(TailCollarError::MathOverflow)?
                .checked_add(BPS_DENOM - 1)
                .ok_or(TailCollarError::MathOverflow)?
                / BPS_DENOM;
            let cost_i128 = i128::try_from(cost_u128).map_err(|_| TailCollarError::MathOverflow)?;
            let won = (outcomes_mask & (1u8 << i)) != 0;
            let leg_pnl = if won {
                i128::from(leg.shares_e6)
                    .checked_sub(cost_i128)
                    .ok_or(TailCollarError::MathOverflow)?
            } else {
                -cost_i128
            };
            equity = equity
                .checked_add(leg_pnl)
                .ok_or(TailCollarError::MathOverflow)?;
        }
    }

    if equity <= 0 {
        Ok(0)
    } else {
        u64::try_from(equity).map_err(|_| TailCollarError::MathOverflow)
    }
}
