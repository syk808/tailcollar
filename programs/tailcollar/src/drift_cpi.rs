//! Canonical Drift Protocol v2 Guarded CPI Order Builder & Dispatcher (zero-float u128).
//!
//! Wire layout matches `drift-labs/protocol-v2` (`programs/drift/src/state/order_params.rs`)
//! byte-for-byte:
//! - Program ID: `dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH`
//! - Instruction: `place_perp_order` (`sha256("global:place_perp_order")[..8] = 45a15dca787e4cb9`)
//! - `BASE_PRECISION = 1_000_000_000` (`1e9`), `PRICE_PRECISION = 1_000_000` (`1e6`)
//! - Uses standard slippage-clamped `OrderType::Limit` with `bit_flags = 0` and strict `max_ts`
//!   expiry (`place_perp_order` in Drift v2 rejects `ImmediateOrCancel` with `InvalidOrderIOC`).

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    pubkey::Pubkey,
};

use crate::error::TailCollarError;
use crate::risk::BPS_DENOM;

/// Official Drift Protocol v2 Program ID (Mainnet & Devnet).
pub const DRIFT_PROGRAM_ID: Pubkey =
    solana_program::pubkey!("dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH");

/// Canonical Anchor discriminator `sha256("global:place_perp_order")[..8]`.
pub const DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR: [u8; 8] =
    [69, 161, 93, 202, 120, 126, 76, 185];

/// Drift v2 `BASE_PRECISION` (`10^9`).
pub const DRIFT_BASE_PRECISION: u128 = 1_000_000_000;

/// Standard non-IOC bit flags required by Drift v2 `handle_place_perp_order`.
pub const DRIFT_BIT_FLAGS_STANDARD_LIMIT: u8 = 0;

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftOrderType {
    Market,
    Limit,
    TriggerMarket,
    TriggerLimit,
    Oracle,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftMarketType {
    Spot,
    Perp,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftPositionDirection {
    Long,
    Short,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftPostOnlyParam {
    None,
    MustPostOnly,
    TryPostOnly,
    Slide,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftOrderTriggerCondition {
    Above,
    Below,
    TriggeredAbove,
    TriggeredBelow,
}

/// Exact Borsh mirror of `drift::state::order_params::OrderParams`.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriftOrderParams {
    pub order_type: DriftOrderType,
    pub market_type: DriftMarketType,
    pub direction: DriftPositionDirection,
    pub user_order_id: u8,
    pub base_asset_amount: u64,
    pub price: u64,
    pub market_index: u16,
    pub reduce_only: bool,
    pub post_only: DriftPostOnlyParam,
    pub bit_flags: u8,
    pub max_ts: Option<i64>,
    pub trigger_price: Option<u64>,
    pub trigger_condition: DriftOrderTriggerCondition,
    pub oracle_price_offset: Option<i32>,
    pub auction_duration: Option<u8>,
    pub auction_start_price: Option<i64>,
    pub auction_end_price: Option<i64>,
}

/// Construct slippage-bounded, max_ts-guarded Drift v2 `OrderParams` directly from verified Pyth spot & firewall bounds.
#[allow(clippy::too_many_arguments)]
pub fn build_guarded_drift_order_params(
    target_perp_notional_e6: i64,
    spot_price_e6: u64,
    quoted_slippage_bps: u16,
    market_index: u16,
    user_order_id: u8,
    current_unix_ts: i64,
    max_oracle_staleness_sec: u32,
) -> Result<DriftOrderParams, TailCollarError> {
    if target_perp_notional_e6 == 0 {
        return Err(TailCollarError::InvalidDriftCpi);
    }
    if spot_price_e6 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    if quoted_slippage_bps >= 10_000 {
        return Err(TailCollarError::SlippageLimitExceeded);
    }

    let is_long = target_perp_notional_e6 > 0;
    let abs_notional = u128::from(target_perp_notional_e6.unsigned_abs());
    let spot_u128 = u128::from(spot_price_e6);

    // base_asset_amount (1e9) = floor(|notional_e6| * 1e9 / spot_e6)
    let base_u128 = abs_notional
        .checked_mul(DRIFT_BASE_PRECISION)
        .ok_or(TailCollarError::MathOverflow)?
        / spot_u128;
    if base_u128 == 0 {
        return Err(TailCollarError::InvalidDriftCpi);
    }
    let base_asset_amount =
        u64::try_from(base_u128).map_err(|_| TailCollarError::MathOverflow)?;

    // Slippage-clamped worst-case execution limit price:
    //   LONG  => floor(spot * (10000 + slip) / 10000)
    //   SHORT => ceil(spot * (10000 - slip) / 10000)
    let slip = u128::from(quoted_slippage_bps);
    let limit_price_u128 = if is_long {
        spot_u128
            .checked_mul(BPS_DENOM + slip)
            .ok_or(TailCollarError::MathOverflow)?
            / BPS_DENOM
    } else {
        spot_u128
            .checked_mul(BPS_DENOM - slip)
            .ok_or(TailCollarError::MathOverflow)?
            .checked_add(BPS_DENOM - 1)
            .ok_or(TailCollarError::MathOverflow)?
            / BPS_DENOM
    };
    if limit_price_u128 == 0 {
        return Err(TailCollarError::InvalidDriftCpi);
    }
    let limit_price = u64::try_from(limit_price_u128).map_err(|_| TailCollarError::MathOverflow)?;

    let max_ts = current_unix_ts
        .checked_add(i64::from(max_oracle_staleness_sec))
        .ok_or(TailCollarError::MathOverflow)?;

    Ok(DriftOrderParams {
        order_type: DriftOrderType::Limit,
        market_type: DriftMarketType::Perp,
        direction: if is_long {
            DriftPositionDirection::Long
        } else {
            DriftPositionDirection::Short
        },
        user_order_id,
        base_asset_amount,
        price: limit_price,
        market_index,
        reduce_only: false,
        post_only: DriftPostOnlyParam::None,
        bit_flags: DRIFT_BIT_FLAGS_STANDARD_LIMIT,
        max_ts: Some(max_ts),
        trigger_price: None,
        trigger_condition: DriftOrderTriggerCondition::Above,
        oracle_price_offset: None,
        auction_duration: None,
        auction_start_price: None,
        auction_end_price: None,
    })
}

/// Encode exact Anchor `place_perp_order(OrderParams)` instruction data (48 bytes for standard Limit+max_ts order).
pub fn encode_place_perp_order_ix_data(
    params: &DriftOrderParams,
) -> Result<Vec<u8>, TailCollarError> {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(&DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR);
    params
        .serialize(&mut data)
        .map_err(|_| TailCollarError::InvalidDriftCpi)?;
    Ok(data)
}

/// Dispatch live signed PDA CPI to Drift Protocol v2 `place_perp_order`.
///
/// Expected `cpi_accounts`:
/// - `cpi_accounts[0]`: Drift program (`dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH`, executable)
/// - `cpi_accounts[1]`: Drift `state` account (owned by `DRIFT_PROGRAM_ID`)
/// - `cpi_accounts[2]`: Drift `user` account (writable, owned by `DRIFT_PROGRAM_ID`, matches pinned `expected_drift_user`)
/// - `cpi_accounts[3..]`: Drift remaining accounts (oracles, perp/spot markets; none may alias `basket_pda_ai`)
///
/// Note on order lifecycle: Drift `place_perp_order` places a slippage-clamped Limit order expiring at `max_ts`.
/// Production funds reconciliation must verify realized fills / cancel unfilled legs on settlement.
pub fn dispatch_drift_place_perp_order_cpi<'a>(
    basket_pda_ai: &AccountInfo<'a>,
    basket_signer_seeds: &[&[u8]],
    expected_drift_user: &Pubkey,
    cpi_accounts: &[AccountInfo<'a>],
    ix_data: Vec<u8>,
) -> ProgramResult {
    if *expected_drift_user == Pubkey::default() {
        return Err(TailCollarError::InvalidDriftCpi.into());
    }
    if cpi_accounts.len() < 3 {
        return Err(TailCollarError::InvalidDriftCpi.into());
    }
    let drift_prog_ai = &cpi_accounts[0];
    if *drift_prog_ai.key != DRIFT_PROGRAM_ID || !drift_prog_ai.executable {
        return Err(TailCollarError::InvalidDriftCpi.into());
    }
    let drift_state_ai = &cpi_accounts[1];
    let drift_user_ai = &cpi_accounts[2];
    let remaining = &cpi_accounts[3..];

    if drift_state_ai.owner != &DRIFT_PROGRAM_ID
        || drift_user_ai.owner != &DRIFT_PROGRAM_ID
        || !drift_user_ai.is_writable
        || *drift_user_ai.key != *expected_drift_user
        || *drift_state_ai.key == *basket_pda_ai.key
        || *drift_user_ai.key == *basket_pda_ai.key
    {
        return Err(TailCollarError::InvalidDriftCpi.into());
    }

    let mut metas = Vec::with_capacity(3 + remaining.len());
    metas.push(AccountMeta::new_readonly(*drift_state_ai.key, false));
    metas.push(AccountMeta::new(*drift_user_ai.key, false));
    metas.push(AccountMeta::new_readonly(*basket_pda_ai.key, true));
    for acc in remaining {
        if *acc.key == *basket_pda_ai.key {
            return Err(TailCollarError::InvalidDriftCpi.into());
        }
        if acc.is_writable {
            metas.push(AccountMeta::new(*acc.key, false));
        } else {
            metas.push(AccountMeta::new_readonly(*acc.key, false));
        }
    }

    let ix = Instruction {
        program_id: DRIFT_PROGRAM_ID,
        accounts: metas,
        data: ix_data,
    };

    let mut infos = Vec::with_capacity(4 + remaining.len());
    infos.push(drift_prog_ai.clone());
    infos.push(drift_state_ai.clone());
    infos.push(drift_user_ai.clone());
    infos.push(basket_pda_ai.clone());
    for acc in remaining {
        infos.push(acc.clone());
    }

    invoke_signed(&ix, &infos, &[basket_signer_seeds])
}
