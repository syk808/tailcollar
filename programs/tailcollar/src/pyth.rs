//! Zero-float, zero-dependency Solana Pyth Receiver (`PriceUpdateV2`) on-chain binary verifier.
//!
//! Layout matches `pyth-solana-receiver-sdk` `PriceUpdateV2` byte-for-byte:
//!   [0..8]    Anchor discriminator (`sha256("account:PriceUpdateV2")[..8]`)
//!   [8..40]   write_authority: Pubkey
//!   [40]      verification_level tag (`0` = Partial { num_signatures: u8 }, `1` = Full)
//!   [41..73]  feed_id: [u8; 32]       (when verification_level == 1 / Full)
//!   [73..81]  price: i64
//!   [81..89]  conf: u64
//!   [89..93]  exponent: i32
//!   [93..101] publish_time: i64
//!   [101..109] prev_publish_time: i64
//!   [109..117] ema_price: i64
//!   [117..125] ema_conf: u64
//!   [125..133] posted_slot: u64

use solana_program::pubkey::Pubkey;

use crate::error::TailCollarError;

/// Official Pyth Solana Receiver Program ID (Mainnet & Devnet):
/// `rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`
pub const PYTH_RECEIVER_PROGRAM_ID: Pubkey =
    solana_program::pubkey!("rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ");

/// Exact Anchor discriminator `sha256("account:PriceUpdateV2")[..8]`.
pub const PRICE_UPDATE_V2_DISCRIMINATOR: [u8; 8] = [34, 241, 35, 99, 157, 126, 244, 205];

/// Official Pyth SOL/USD price feed ID (`ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d`).
pub const SOL_USD_FEED_ID: [u8; 32] = [
    0xef, 0x0d, 0x8b, 0x6f, 0xda, 0x2c, 0xeb, 0xa4, 0x1d, 0xa1, 0x5d, 0x40, 0x95, 0xd1, 0xda, 0x39,
    0x2a, 0x0d, 0x2f, 0x8e, 0xd0, 0xc6, 0xc7, 0xbc, 0x0f, 0x4c, 0xfa, 0xc8, 0xc2, 0x80, 0xb5, 0x6d,
];

/// Minimum byte length of a `VerificationLevel::Full` `PriceUpdateV2` account.
pub const MIN_FULL_PRICE_UPDATE_V2_LEN: usize = 133;

/// Hard ceiling on vault-pinned confidence width tolerance (5.00% = 500 bps).
pub const MAX_ALLOWED_CONF_BPS: u16 = 500;

/// Bounded positive clock-skew tolerance (seconds) between Pythnet UTC publish_time
/// and Solana cluster median `Clock::unix_timestamp` (matches pyth-solana-receiver-sdk practice).
pub const PYTH_MAX_FUTURE_SKEW_SEC: i64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedPythQuote {
    /// Positive spot price normalized to 6 decimal places (`1e6 = $1.00`) using pure integer math.
    pub spot_price_e6: u64,
    /// Unix timestamp (seconds) attested by Pyth Wormhole guardians.
    pub publish_time: i64,
    /// Confidence interval width in basis points (ceiling-rounded).
    pub conf_bps: u16,
    /// Solana slot in which the Pyth update was posted.
    pub posted_slot: u64,
}

fn read_i64_le(data: &[u8], offset: usize) -> Result<i64, TailCollarError> {
    let slice: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or(TailCollarError::InvalidPythOracle)?
        .try_into()
        .map_err(|_| TailCollarError::InvalidPythOracle)?;
    Ok(i64::from_le_bytes(slice))
}

fn read_u64_le(data: &[u8], offset: usize) -> Result<u64, TailCollarError> {
    let slice: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or(TailCollarError::InvalidPythOracle)?
        .try_into()
        .map_err(|_| TailCollarError::InvalidPythOracle)?;
    Ok(u64::from_le_bytes(slice))
}

fn read_i32_le(data: &[u8], offset: usize) -> Result<i32, TailCollarError> {
    let slice: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or(TailCollarError::InvalidPythOracle)?
        .try_into()
        .map_err(|_| TailCollarError::InvalidPythOracle)?;
    Ok(i32::from_le_bytes(slice))
}

/// Strictly verify and decode a Solana Pyth `PriceUpdateV2` account without floating-point math.
pub fn parse_and_verify_pyth_data(
    account_owner: &Pubkey,
    data: &[u8],
    expected_feed_id: &[u8; 32],
    max_conf_bps: u16,
) -> Result<VerifiedPythQuote, TailCollarError> {
    if *account_owner != PYTH_RECEIVER_PROGRAM_ID {
        return Err(TailCollarError::InvalidPythOracle);
    }
    if max_conf_bps == 0 || max_conf_bps > MAX_ALLOWED_CONF_BPS {
        return Err(TailCollarError::OracleConfidenceTooWide);
    }
    if data.len() < MIN_FULL_PRICE_UPDATE_V2_LEN {
        return Err(TailCollarError::InvalidPythOracle);
    }
    if data[0..8] != PRICE_UPDATE_V2_DISCRIMINATOR {
        return Err(TailCollarError::InvalidPythOracle);
    }
    // Require full Wormhole guardian verification (`VerificationLevel::Full == 1u8`).
    if data[40] != 1 {
        return Err(TailCollarError::InvalidPythOracle);
    }
    if &data[41..73] != expected_feed_id.as_slice() {
        return Err(TailCollarError::OracleFeedMismatch);
    }

    let raw_price = read_i64_le(data, 73)?;
    let raw_conf = read_u64_le(data, 81)?;
    let exponent = read_i32_le(data, 89)?;
    let publish_time = read_i64_le(data, 93)?;
    let posted_slot = read_u64_le(data, 125)?;

    if raw_price <= 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    if publish_time <= 0 {
        return Err(TailCollarError::StaleOracleTimestamp);
    }
    if !(-18..=6).contains(&exponent) {
        return Err(TailCollarError::InvalidPythOracle);
    }

    let price_u128 = raw_price as u128;
    let conf_u128 = raw_conf as u128;

    // Exact cross-multiplied confidence interval check: conf / price <= max_conf_bps / 10_000
    let conf_scaled = conf_u128
        .checked_mul(10_000)
        .ok_or(TailCollarError::MathOverflow)?;
    let max_allowed = price_u128
        .checked_mul(max_conf_bps as u128)
        .ok_or(TailCollarError::MathOverflow)?;
    if conf_scaled > max_allowed {
        return Err(TailCollarError::OracleConfidenceTooWide);
    }

    // Ceiling-rounded conf_bps for telemetry (guaranteed <= max_conf_bps <= 500)
    let conf_bps_u128 = conf_scaled
        .checked_add(price_u128 - 1)
        .ok_or(TailCollarError::MathOverflow)?
        / price_u128;
    let conf_bps = u16::try_from(conf_bps_u128).map_err(|_| TailCollarError::MathOverflow)?;

    // Pure integer normalization to 6-decimal USDC quote (`spot_price_e6`).
    let scale_exp = 6i32 + exponent; // guaranteed in -12..=12
    let spot_u128 = if scale_exp >= 0 {
        let factor = 10u128.pow(scale_exp as u32);
        price_u128
            .checked_mul(factor)
            .ok_or(TailCollarError::MathOverflow)?
    } else {
        let divisor = 10u128.pow((-scale_exp) as u32);
        price_u128 / divisor
    };
    if spot_u128 == 0 {
        return Err(TailCollarError::InvalidOraclePrice);
    }
    let spot_price_e6 = u64::try_from(spot_u128).map_err(|_| TailCollarError::MathOverflow)?;

    Ok(VerifiedPythQuote {
        spot_price_e6,
        publish_time,
        conf_bps,
        posted_slot,
    })
}

/// Validate Pyth settlement timestamp against both freshness/clock-skew AND pre-entry replay.
pub fn verify_pyth_settlement_timestamp(
    publish_time: i64,
    last_rebalance_ts: i64,
    current_unix_ts: i64,
    max_staleness_sec: u32,
) -> Result<(), TailCollarError> {
    crate::risk::check_oracle_freshness_with_skew(
        publish_time,
        current_unix_ts,
        max_staleness_sec,
        PYTH_MAX_FUTURE_SKEW_SEC,
    )?;
    // Strictly forbid settling with a historical Pyth quote published at or before position entry.
    if publish_time <= last_rebalance_ts {
        return Err(TailCollarError::StaleOracleTimestamp);
    }
    Ok(())
}
