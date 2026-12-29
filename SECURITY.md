# TailCollar Security & Adversarial Audit Summary (`v1.0.0`)

TailCollar was hardened across **4 independent clean-context adversarial blind-audit cycles** before reaching `v1.0.0` (Colosseum Eternal Final Release).

## 1. On-Chain Solana SBF Risk Firewall Invariants (`programs/tailcollar/`)

All arithmetic in `risk.rs`, `pyth.rs`, `basket.rs`, and `drift_cpi.rs` uses **pure `u128` / `i128` checked integer math with zero floating-point instructions**:

| Error Code | Name | Enforced On-Chain Invariant |
|---|---|---|
| `6002` | `VaultPaused` | Owner emergency circuit breaker blocks new rebalances while allowing epoch settlement. |
| `6007` | `InvalidOraclePrice` | Rejects `price <= 0` or `spot_price_e6 == 0`. |
| `6008` | `InvalidEventProbability` | Enforces `0 < event_prob_bps < 10_000`. |
| `6009` | `StaleOracleTimestamp` | Enforces `now - publish_time <= max_oracle_staleness_sec`, monotonic cross-epoch entry watermarks on `BasketPolicy` (`publish_time >= last_rebalance_ts`), and strict post-entry settlement (`publish_time > last_rebalance_ts`) on both `VaultPolicy` and `BasketPolicy`. |
| `6010` | `FutureOracleTimestamp` | Rejects `publish_time > now + 10s` (bounded Solana validator clock skew). |
| `6011` | `SlippageLimitExceeded` | Caps `quoted_slippage_bps <= max_slippage_bps` (bound into Drift limit price). |
| `6012` | `LeverageLimitExceeded` | Enforces `|perp_notional| <= collateral * max_leverage_bps / 10_000`. |
| `6013` | `HedgeBudgetExceeded` | Caps upfront binary hedge premium (`ceil_div`) within `max_hedge_budget_bps`. |
| `6014` | `JumpVarLimitExceeded` | Enforces algebraic Jump-VaR conservation: `perp_jump_loss + total_hedge_cost - effective_gross_payout <= max_tail_loss`. |
| `6017` | `EpochNotSettled` | Prevents overwriting an unsettled active perp/hedge epoch (anti-PnL-wipeout). |
| `6019` | `InvalidPythOracle` | Verifies Pyth Receiver program owner (`rec5EKMG...`), `PriceUpdateV2` discriminator, and `VerificationLevel::Full` quorum. |
| `6020` | `OracleFeedMismatch` | Verifies exact 32-byte Pyth `feed_id` matches the vault-pinned feed. |
| `6021` | `OracleConfidenceTooWide` | Rejects wide Pyth uncertainty bands (`conf * 10_000 > price * max_conf_bps`). |
| `6022` | `LegConcentrationExceeded` | Unconditionally enforces `max_single_leg_bps` on BOTH raw shares AND basis-adjusted effective payout (prevents 1-leg & dummy-leg bypasses). |
| `6023` | `InvalidBasketParams` | Rejects empty baskets, >3 legs, zero-share legs, or negative-yield legs (`coverage_weight_bps <= event_prob_bps`). |
| `6024` | `InvalidDriftCpi` | Verifies Drift v2 program ID, pinned `drift_user`, writable/owner flags, and non-aliasing before `invoke_signed`. |

## 2. Adversarial Findings Mitigated Across Audit Rounds

1. **Drift v2 `IOC` Order Revert (Blocking — Fixed in `v0.3.0`)**: Verified against `drift-labs/protocol-v2` that `place_perp_order` rejects `bit_flags = 0x01 (IOC)` with `InvalidOrderIOC`. Switched `drift_cpi.rs` and `portfolio.py` to canonical `Limit + max_ts` with `bit_flags = 0x00` (48-byte Borsh payload, discriminator `45a15dca787e4cb9`).
2. **Concentration Cap & Dummy-Leg Bypass (Blocking — Fixed in `v0.3.0`)**: Closed single-leg and zero-weight dummy-leg bypasses by applying `max_single_leg_bps` unconditionally whenever `total_shares > 0` across BOTH raw shares and effective payout, plus requiring `coverage_weight_bps > event_prob_bps`.
3. **Negative-Yield Jump-VaR Truncation (Blocking — Fixed in `v0.3.0`)**: Replaced saturating net-payout subtraction with exact signed algebraic conservation `perp_jump_loss + total_hedge_cost - effective_gross_payout`.
4. **Cross-Epoch Pyth Replay & Unpinned Accounts (High — Fixed in `v0.2.0`/`v0.3.0`)**: Added vault-pinned `pyth_feed_id`, pinned `drift_user`, monotonic `last_rebalance_ts` watermark, and strict `publish_time > last_rebalance_ts` settlement gate.
5. **Copula Calibration vs Equal-Budget MC Parity (Medium — Fixed in `v0.3.0`)**: Aligned `portfolio.py` to exact Simpson Gaussian-copula conditional hit quadrature and SPD-checked equal-budget Monte Carlo (`-77.5%` conditional all-miss reduction vs single-leg on identical upfront budget).

## 3. Mainnet Production Readiness Checklist (Honest Scope)

- **Live Devnet Proofs**: Program `DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL` (`145 KB` SBF) is deployed and exercised live on Solana Devnet (`InitializeBasketVault`, live Pyth `SOL/USD` 3-leg `ExecutePythBasketRebalance`, bitmask `SettlePythBasketEpoch`).
- **Pre-Mainnet Capital Controls**: Before deploying real mainnet USDC capital, pair the Drift v2 `Limit + max_ts` CPI dispatch with a realized-fill / cancel-on-settle reconciliation hook (reading Drift `User.perp_positions` settled fills) and migrate vault `authority` to a Squads multisig.
