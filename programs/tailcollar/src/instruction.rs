//! Borsh-encoded instruction set for the TailCollar Solana Program.
//!
//! Dual-signer security model:
//! - `authority` owns vault policy & epoch settlement.
//! - `keeper` can execute rebalances ONLY when co-signed by `oracle_authority`, preventing a
//!   compromised keeper from spoofing spot prices, catalyst odds, oracle timestamps, or slippage.

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::pubkey::Pubkey;

use crate::basket::CatalystLegInput;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum TailCollarInstruction {
    /// Initialize a PDA Event-Collar Vault with strict on-chain Risk Firewall bounds.
    /// Immune to 1-lamport PDA pre-funding DoS via allocate+assign fallback.
    ///
    /// Accounts:
    /// 0. `[signer, writable]` authority (vault owner & rent payer)
    /// 1. `[writable]` vault_pda (`["tailcollar", authority, vault_id_le]`)
    /// 2. `[]` system_program
    InitializeVault {
        vault_id: u64,
        keeper: Pubkey,
        oracle_authority: Pubkey,
        initial_collateral_e6: u64,
        max_leverage_bps: u32,
        max_jump_var_bps: u16,
        max_hedge_budget_bps: u16,
        max_oracle_staleness_sec: u32,
        max_slippage_bps: u16,
        jump_shock_bps: u16,
        /// Optional pinned Pyth feed ID (all-zero = dual-signer mode; non-zero = strictly Pyth-pinned).
        pyth_feed_id: [u8; 32],
        /// Max Pyth conf width in bps (1..=500 when Pyth-pinned, 0 otherwise).
        max_pyth_conf_bps: u16,
    },

    /// Update Risk Firewall policy parameters or rotate keeper/oracle (authority-only).
    /// Mutating risk bounds, oracle_authority, or pinned Pyth feed requires no active unsettled position.
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` vault_pda
    UpdatePolicy {
        keeper: Pubkey,
        oracle_authority: Pubkey,
        max_leverage_bps: u32,
        max_jump_var_bps: u16,
        max_hedge_budget_bps: u16,
        max_oracle_staleness_sec: u32,
        max_slippage_bps: u16,
        jump_shock_bps: u16,
        pyth_feed_id: [u8; 32],
        max_pyth_conf_bps: u16,
    },

    /// Toggle emergency circuit breaker pause (authority-only).
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` vault_pda
    SetPaused { paused: bool },

    /// Execute a Risk-Firewall-checked Event-Collar rebalance.
    /// Requires BOTH `actor` (`authority` or `keeper`) AND `oracle_authority` as signers,
    /// and rejects if a prior epoch has not yet been settled via `SettleEventEpoch`.
    ///
    /// Accounts:
    /// 0. `[signer]` actor (authority or authorized keeper)
    /// 1. `[writable]` vault_pda
    /// 2. `[signer]` oracle_authority (independent quote attestor)
    ExecuteGuardedRebalance {
        target_perp_notional_e6: i64,
        target_hedge_shares_e6: u64,
        spot_price_e6: u64,
        event_prob_bps: u16,
        oracle_publish_ts: i64,
        quoted_slippage_bps: u16,
    },

    /// Settle an active event epoch's realized perp + binary hedge PnL into collateral.
    /// Requires BOTH `authority` AND `oracle_authority` as signers.
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` vault_pda
    /// 2. `[signer]` oracle_authority
    SettleEventEpoch {
        realized_spot_e6: u64,
        event_occurred: bool,
    },

    /// Execute a Risk-Firewall-checked Event-Collar rebalance reading spot price & publish_time
    /// trustlessly from the vault's PINNED on-chain Pyth Receiver `PriceUpdateV2` feed.
    ///
    /// Accounts:
    /// 0. `[signer]` actor (authority or authorized keeper)
    /// 1. `[writable]` vault_pda (must have non-zero pinned `pyth_feed_id`)
    /// 2. `[signer]` oracle_authority (attests off-chain Polymarket probability & slippage)
    /// 3. `[]` pyth_price_update (owned by Pyth Receiver `rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`)
    ExecutePythGuardedRebalance {
        target_perp_notional_e6: i64,
        target_hedge_shares_e6: u64,
        event_prob_bps: u16,
        quoted_slippage_bps: u16,
    },

    /// Settle an active event epoch using the vault's PINNED on-chain Pyth `PriceUpdateV2` spot feed.
    /// Strictly requires `pyth.publish_time > vault.last_rebalance_ts` (blocks pre-entry oracle replay).
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` vault_pda (must have non-zero pinned `pyth_feed_id`)
    /// 2. `[signer]` oracle_authority (attests binary catalyst outcome)
    /// 3. `[]` pyth_price_update (owned by Pyth Receiver `rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`)
    SettlePythEventEpoch {
        event_occurred: bool,
    },

    /// Initialize a Pyth-pinned Multi-Catalyst Event-Collar Basket PDA (v0.3.0, up to 3 correlated legs)
    /// with basis-adjusted Jump-VaR enforcement, single-leg concentration cap, and Drift v2 CPI support.
    ///
    /// Accounts:
    /// 0. `[signer, writable]` authority
    /// 1. `[writable]` basket_pda (`["tailcollar_basket", authority, basket_id_le]`)
    /// 2. `[]` system_program
    InitializeBasketVault {
        basket_id: u64,
        keeper: Pubkey,
        oracle_authority: Pubkey,
        initial_collateral_e6: u64,
        max_leverage_bps: u32,
        max_jump_var_bps: u16,
        max_hedge_budget_bps: u16,
        max_single_leg_bps: u16,
        max_oracle_staleness_sec: u32,
        max_slippage_bps: u16,
        jump_shock_bps: u16,
        drift_market_index: u16,
        /// Optional pinned Drift Protocol v2 `User` account (all-zero = dry-run/non-CPI only).
        drift_user: Pubkey,
        pyth_feed_id: [u8; 32],
        max_pyth_conf_bps: u16,
    },

    /// Execute a Pyth-verified Multi-Catalyst Basket rebalance with basis-haircut Jump-VaR,
    /// unconditional concentration cap, canonical Drift v2 `place_perp_order` payload construction, and optional live CPI.
    ///
    /// Accounts:
    /// 0. `[signer]` actor (authority or authorized keeper)
    /// 1. `[writable]` basket_pda
    /// 2. `[signer]` oracle_authority (attests catalyst probs, conditional coverage weights & slippage)
    /// 3. `[]` pyth_price_update (Pyth Receiver `PriceUpdateV2`)
    /// 4.. `[optional, when dispatch_drift_cpi == true]` drift_program, drift_state, drift_user (mut), remaining_accounts...
    ExecutePythBasketRebalance {
        target_perp_notional_e6: i64,
        legs: Vec<CatalystLegInput>,
        quoted_slippage_bps: u16,
        user_order_id: u8,
        dispatch_drift_cpi: bool,
    },

    /// Settle an active Multi-Catalyst Basket epoch using the pinned Pyth feed and outcome bitmask.
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` basket_pda
    /// 2. `[signer]` oracle_authority
    /// 3. `[]` pyth_price_update (Pyth Receiver `PriceUpdateV2`)
    SettlePythBasketEpoch {
        outcomes_mask: u8,
    },

    /// Toggle emergency circuit breaker pause on a Multi-Catalyst Basket PDA (authority-only).
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` basket_pda
    SetBasketPaused {
        paused: bool,
    },

    /// Update Multi-Catalyst Basket policy or rotate keeper/oracle/Drift account (authority-only).
    /// Keeper may be rotated anytime; mutating risk bounds, oracle, Pyth pin, or Drift config requires no open position.
    ///
    /// Accounts:
    /// 0. `[signer]` authority
    /// 1. `[writable]` basket_pda
    UpdateBasketPolicy {
        keeper: Pubkey,
        oracle_authority: Pubkey,
        max_leverage_bps: u32,
        max_jump_var_bps: u16,
        max_hedge_budget_bps: u16,
        max_single_leg_bps: u16,
        max_oracle_staleness_sec: u32,
        max_slippage_bps: u16,
        jump_shock_bps: u16,
        drift_market_index: u16,
        drift_user: Pubkey,
        pyth_feed_id: [u8; 32],
        max_pyth_conf_bps: u16,
    },
}
