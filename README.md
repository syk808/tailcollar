# TailCollar — Solana Guarded Prediction-Perp Structured Hedge Protocol

**Live Interactive Terminal**: https://syk808.github.io/tailcollar/
**Solana Devnet Program (`v1.0.0` Final Release · SBF `v0.3` Live)**: [`DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL`](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet)
**Security & Adversarial Audit Report**: [`SECURITY.md`](./SECURITY.md) (4 clean-context blind audits passed)
**Target Track**: Colosseum Eternal (Solana Ecosystem · DeFi / Prediction-Perp Risk Infrastructure)

TailCollar lets perpetual futures traders and autonomous rebalancing agents pair **perpetual exposure** with **opposite-polarity single or multi-catalyst binary prediction-market tail protection** inside a non-custodial **Solana PDA Vault / Basket** guarded by a deterministic, overflow-checked **`u128` On-Chain Risk Firewall** and canonical **Drift Protocol v2 CPI** order builder.

## Live Solana Devnet Proofs (`v0.3.0`)

| Artifact | On-Chain Address / Signature | Proof |
|---|---|---|
| **Solana SBF Program (`145 KB`, `v0.3.0`)** | `DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL` | [Explorer](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet) |
| **In-Place v0.3 SBF Upgrade Tx** | `31gy5t2XJdtA...3ayXFKm` | [Explorer Tx](https://explorer.solana.com/tx/31gy5t2XJdtAsf1eEUa7pRMzYSkJhvhoegKgj36NrcLQjR7iAHUs9k6csUADE5nb3K1JNL59JcTLhLGMU3ayXFKm?cluster=devnet) |
| **Multi-Catalyst Basket PDA (`basket_id=1`, 297B, `TCLRBKT3`)** | `FoXUK8vknWfPd9a4nRqeR74KEKqgoFbd899szfPfLZNe` | [Explorer](https://explorer.solana.com/address/FoXUK8vknWfPd9a4nRqeR74KEKqgoFbd899szfPfLZNe?cluster=devnet) |
| **v0.3 `InitializeBasketVault` Tx** | `2BLhXFqYy3Dz...uLmCovBj` | [Explorer Tx](https://explorer.solana.com/tx/2BLhXFqYy3DzHCAicmgTsCFgUi6fszdELZjwkS9jZEap2hGskGZhS5dy6NbVmp6QUgQp6AwAdJLAB48ruLmCovBj?cluster=devnet) |
| **v0.3 Live Pyth 3-Leg `ExecutePythBasketRebalance` Tx** | `2UwCuPqRPbFS...GhXGQkd6` | [Explorer Tx](https://explorer.solana.com/tx/2UwCuPqRPbFSZ1R4zJ4kJZ28AY7WmWDSYJB15aaNwCEvedHLcy5BRJKrfCbJ8Vi1tyeH4d4nFZs37e1zGhXGQkd6?cluster=devnet) · [Pyth SOL/USD](https://explorer.solana.com/address/7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE?cluster=devnet) |
| **v0.3 Live Pyth `SettlePythBasketEpoch` Tx (`mask=0b101`)** | `bYnZBtReAJFM...51bsMcG7ou` | [Explorer Tx](https://explorer.solana.com/tx/bYnZBtReAJFMTaEgcHC9s5xQVSCXf2GmjMHTXr8TLUokpU6r1uePnHdw38Ysz35fugQ7i1F6Uv2J851bsMcG7ou?cluster=devnet) |
| **v0.2 Pyth-Pinned Vault PDA (`vault_id=2`, 224B, Backwards-Compat)** | `Ak6xirA4RhAFFfQvN694WVUh7ysyBgArUxxaEmmcs4zY` | [Explorer](https://explorer.solana.com/address/Ak6xirA4RhAFFfQvN694WVUh7ysyBgArUxxaEmmcs4zY?cluster=devnet) |
| **Live Runtime Firewall Rejections** | Unhedged -> `6014` · Double Rebalance -> `6017` · Legacy Bypass -> `6019` · Pre-Entry/Cross-Epoch Pyth Replay -> `6009` · Concentration -> `6022` · Dummy Leg -> `6023` | Verified on Devnet & unit tests |

## Core Architecture (`v1.0.0` Final Release)

1. **Solana Native Rust Program (`programs/tailcollar/`)**:
   - **Multi-Catalyst Event-Collar Basket PDA (`basket.rs`, 297 bytes, `TCLRBKT3`)**: Extends `v0.2.0` (`TCLRVLT2`, 100% backwards-compatible) to diversify tail protection across up to 3 correlated binary catalysts. Enforces unconditional single-leg concentration caps (`max_single_leg_bps` on BOTH raw shares and effective basis-adjusted payout, closing 1-leg & dummy-leg bypasses via `6022`/`6023`), strictly positive leg yield (`coverage_weight_bps > event_prob_bps`), exact algebraic Jump-VaR (`perp_jump_loss + total_hedge_cost - effective_gross_payout <= max_tail_loss`), monotonic cross-epoch Pyth watermarks, `UpdateBasketPolicy` (tag `11`), and bitmask multi-leg settlement (`SettlePythBasketEpoch`).
   - **Canonical Drift Protocol v2 Guarded CPI (`drift_cpi.rs`)**: Builds byte-for-byte Anchor `place_perp_order` (`sha256("global:place_perp_order")[..8] = 45a15dca787e4cb9`, 48B Borsh `OrderParams`, `Limit + max_ts`, `bit_flags = 0x00`) with slippage-clamped limit prices and pinned `drift_user` / owner / writable / non-aliasing checks before `invoke_signed` PDA dispatch. *(Production accounting note: Drift Limit orders placed via CPI require realized-fill verification / cancel-on-settle reconciliation before live capital.)*
   - **Multi-Asset Vault-Pinned Pyth Receiver `PriceUpdateV2` Verifier (`pyth.rs` & `keeper.py`)**: Pure `u128` verification across Solana Devnet `SOL/USD`, `BTC/USD`, and `ETH/USD` feeds — enforcing Pyth Receiver ownership, Anchor discriminator, `VerificationLevel::Full` quorum (`6019`), exact 32-byte `feed_id` match (`6020`), integer confidence width (`6021`), bounded `+10s` clock skew, and fail-closed staleness / post-entry settlement (`6009`).
2. **Multi-Catalyst Portfolio Optimizer, Funding-Carry Break-Even Engine & Autonomous Keeper (`tailcollar_engine/`)**:
   - Bit-exact Python integer mirrors of `risk.rs`, `pyth.rs`, `basket.rs`, and `drift_cpi.rs` (`6002..6024`, byte-for-byte 48B Drift payload parity).
   - **Consistent Gaussian-Copula Calibration & Equal-Budget MC (`portfolio.py`)**: Calibrates per-leg `coverage_weight_bps` via exact Simpson quadrature of the Gaussian-copula conditional hit probability `P(E=1 | J=1)` and benchmarks 10,000-path SPD correlated jump-diffusion (`rho_jump=0.78, rho_inter=0.45`) on equal upfront hedge budgets — cutting conditional all-miss basis risk by **`77.5%`** (`56.1% -> 12.6%`) and reducing equal-budget CVaR(99%) from `72.7%` (single-leg) to `62.0%` (3-leg basket).
   - **Funding-Carry Break-Even Matrix & Fail-Closed Autonomous Keeper (`simulator.py`, `keeper.py`)**: Maps 1.5x–3.0x LONG/SHORT upfront hedge cost against live signed funding carry APR and break-even holding days, and emits exact integer Borsh payloads (`ExecutePythGuardedRebalance` & `ExecutePythBasketRebalance`) plus 48B Drift v2 orders.
3. **Interactive Quantitative Terminal (`docs/index.html`)**:
   - Real-time SVG dual-curve payoff diagram, bit-identical `BigInt` Solana Risk Firewall simulator, **Multi-Catalyst Basket & Drift v2 CPI Inspector**, **Multi-Asset Pyth Devnet Feed Matrix (`SOL/USD`, `BTC/USD`, `ETH/USD`)**, **Funding-Carry Break-Even Table**, Basis-Risk Stress Matrix, and live Solana Devnet proofs. See [`SECURITY.md`](./SECURITY.md) for our complete adversarial audit summary.

## Quickstart

```bash
# 1. Run Solana Rust Risk-Firewall, Basket, Pyth & Drift CPI tests (0 warnings)
cd programs/tailcollar && cargo test -- --nocapture

# 2. Build deployable Solana SBF bytecode (.so)
cargo-build-sbf

# 3. Run Python parity, copula, and Risk Firewall tests
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
ruff check tailcollar_engine tests
pytest -v

# 4. Refresh live snapshot (Hyperliquid + Polymarket + Solana Devnet RPC)
tailcollar-sim --live --out docs/data/tailcollar_live_snapshot.json
```
