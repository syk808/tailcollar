//! On-chain PDA state layout for TailCollar Event-Collar Vaults.

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::pubkey::Pubkey;

pub const VAULT_SEED: &[u8] = b"tailcollar";
pub const VAULT_DISCRIMINATOR: [u8; 8] = *b"TCLRVLT2";

/// Deterministic on-chain vault state holding risk-firewall bounds, dual-signer roles, & active collar legs.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct VaultPolicy {
    pub discriminator: [u8; 8],
    pub authority: Pubkey,
    pub keeper: Pubkey,
    /// Independent oracle signer required to co-sign spot/catalyst/slippage quotes on rebalance.
    pub oracle_authority: Pubkey,
    pub vault_id: u64,
    /// Accounted USDC collateral notional (1e6 precision).
    pub collateral_usdc_e6: u64,
    /// Signed perpetual notional (1e6 precision; >0 long, <0 short).
    pub perp_notional_e6: i64,
    /// Binary prediction-market tail-hedge shares (1e6 precision; pays 1 USDC/share if catalyst fires).
    pub event_hedge_shares_e6: u64,
    /// Entry probability of the adverse binary catalyst (bps: 1..=9999).
    pub hedge_entry_prob_bps: u16,
    /// Hard leverage cap in bps (e.g. 30_000 = 3.00x).
    pub max_leverage_bps: u32,
    /// Hard worst-case Jump-VaR loss cap as bps of collateral (e.g. 1_500 = 15.00%).
    pub max_jump_var_bps: u16,
    /// Hard event-hedge premium budget cap as bps of collateral (e.g. 1_000 = 10.00%).
    pub max_hedge_budget_bps: u16,
    /// Max permitted oracle age in seconds (rejects stale feeds).
    pub max_oracle_staleness_sec: u32,
    /// Max execution slippage in bps (e.g. 50 = 0.50%).
    pub max_slippage_bps: u16,
    /// Calibrated adverse spot jump shock if binary catalyst triggers (bps, e.g. 1_800 = 18%).
    pub jump_shock_bps: u16,
    /// Last accepted spot price (1e6 USD).
    pub last_spot_e6: u64,
    /// Last accepted catalyst probability (bps).
    pub last_event_prob_bps: u16,
    /// Unix timestamp of last guarded rebalance.
    pub last_rebalance_ts: i64,
    /// Emergency circuit breaker.
    pub paused: bool,
    /// Total guarded rebalances executed.
    pub rebalance_count: u64,
    /// Total settled event epochs.
    pub settled_epochs: u64,
    /// Pinned Pyth Receiver price feed ID (all-zero = dual-signer mode; non-zero = strictly Pyth-pinned).
    pub pyth_feed_id: [u8; 32],
    /// Pinned max Pyth confidence interval width in bps (1..=500 when Pyth-pinned, 0 otherwise).
    pub max_pyth_conf_bps: u16,
    /// PDA canonical bump.
    pub bump: u8,
}

impl VaultPolicy {
    /// Fixed serialized byte length for deterministic Solana rent allocation (224 bytes).
    pub const LEN: usize = 8
        + 32
        + 32
        + 32
        + 8
        + 8
        + 8
        + 8
        + 2
        + 4
        + 2
        + 2
        + 4
        + 2
        + 2
        + 8
        + 2
        + 8
        + 1
        + 8
        + 8
        + 32
        + 2
        + 1;

    pub fn has_open_position(&self) -> bool {
        self.perp_notional_e6 != 0 || self.event_hedge_shares_e6 != 0
    }

    pub fn is_pyth_pinned(&self) -> bool {
        self.pyth_feed_id != [0u8; 32]
    }

    pub fn derive_pda(program_id: &Pubkey, authority: &Pubkey, vault_id: u64) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[VAULT_SEED, authority.as_ref(), &vault_id.to_le_bytes()],
            program_id,
        )
    }
}
