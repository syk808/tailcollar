# TailCollar — Solana Guarded Prediction-Perp Structured Hedge Protocol

**Live Interactive Terminal**: https://syk808.github.io/tailcollar/
**Solana Devnet Program**: [`DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL`](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet)
**Target Track**: Colosseum Eternal (Solana Ecosystem · DeFi / Prediction-Perp Risk Infrastructure)

TailCollar lets perpetual futures traders and autonomous rebalancing agents pair **perpetual exposure** with **opposite-polarity binary prediction-market tail protection** inside a non-custodial **Solana PDA Vault** guarded by a deterministic, overflow-checked **`u128` On-Chain Risk Firewall**.

## Live Solana Devnet Proofs

| Artifact | On-Chain Address / Signature | Proof |
|---|---|---|
| **Solana SBF Program (98.6 KB)** | `DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL` | [Explorer](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet) |
| **Deploy Transaction** | `VDxEetWYJ6Yg...PijXHNH` | [Explorer Tx](https://explorer.solana.com/tx/VDxEetWYJ6YgRmGmr2M57MBbAncYeZHDWZcJ3qLGDtFX1uouHs5F6DPR1ehQ6frjbYEaztZ2dz8MgsngPijXHNH?cluster=devnet) |
| **Live Vault PDA (`vault_id=1`)** | `2kFuTjizPQYdgBTuNUs4SBSagXY23eVffmUG2NLMpCFg` | [Explorer](https://explorer.solana.com/address/2kFuTjizPQYdgBTuNUs4SBSagXY23eVffmUG2NLMpCFg?cluster=devnet) |
| **`InitializeVault` Tx** | `2y9LnEh5i8ux...sznobH7` | [Explorer Tx](https://explorer.solana.com/tx/2y9LnEh5i8uxwLigUfG1ENJggEQ3QfcfUnH6ZDAx5wfbD9HHC5rmXBMkHbVCEonR2AA8zMrY4zKS9dszWsznobH7?cluster=devnet) |
| **Dual-Signed `ExecuteGuardedRebalance`** | `47KwmByf7njd...yQrUe2mT` | [Explorer Tx](https://explorer.solana.com/tx/47KwmByf7njdSoLjPPCUrNZzgJ4mHWYcaUW6HYiFmLqCkWdwUGuaZB5nznru9PHhARNEvXjYh8iJkFVvyQrUe2mT?cluster=devnet) |
| **Live Runtime Firewall Rejections** | Unhedged 2.0x -> `Custom(6014)` (`JumpVarLimitExceeded`); Double Rebalance -> `Custom(6017)` (`EpochNotSettled`) | Verified via Devnet `simulateTransaction` |

## Core Architecture

1. **Solana Native Rust Program (`programs/tailcollar/`)**:
   - Deterministic PDA vault (`["tailcollar", authority, vault_id_le]`, 190 bytes, immune to 1-lamport pre-funded PDA griefing via `transfer + allocate + assign` fallback).
   - **Dual-Signer Oracle Attestation (`v0.1`)**: `ExecuteGuardedRebalance` and `SettleEventEpoch` require BOTH the `actor` (`authority` or `keeper`) AND an independent Ed25519 `oracle_authority` co-signer—eliminating rogue keeper quote/timestamp/slippage spoofing *(Week 2 roadmap upgrades `oracle_authority` to on-chain Pyth/Switchboard pull-feed CPI accounts)*.
   - **Strict Epoch Accounting Discipline**: Blocks a second `ExecuteGuardedRebalance` or mid-position risk-bound mutation (`EpochNotSettled = 6017`) until the active epoch settles cleanly via `SettleEventEpoch` (and rejects empty-vault settlement via `NoActivePosition = 6018`).
   - **Pure `u128` Risk Firewall Invariants (`programs/tailcollar/src/risk.rs`)**: Zero floating-point math enforcing circuit breaker (`6002`), strict positive fresh timestamps rejecting stale/zero/negative (`6009`) and future-spoofed (`6010`) feeds, slippage cap (`6011`), leverage cap (`6012`), ceiling-rounded hedge budget (`6013`), and the **Jump-VaR Conservation Law (`6014`)**.
2. **Closed-Form Optimal Event-Collar Solver & Jump-Diffusion MC Engine (`tailcollar_engine/`)**:
   - Bit-exact Python integer mirror of `programs/tailcollar/src/risk.rs` verified against Rust unit tests (long & short settlement parity, truncation-toward-zero integer division, and all error codes `6002..6018`).
   - Word-boundary regex filtering & `endDate` expiry filtering on live Polymarket Gamma catalysts, pairing each perp leg strictly **opposite** to catalyst risk polarity (`LONG + BEARISH_TAIL`, `SHORT + BULLISH_TAIL`).
   - Runs a 10,000-path Jump-Diffusion Monte Carlo comparing Unhedged Perp vs TailCollar Protected CVaR(99%) and liquidation probability *(note: linear jump-shock model assumes event-shock correlation; basis risk & multi-event correlation matrices are scheduled for Week 3)*.
3. **Interactive Quantitative Terminal (`docs/index.html`)**:
   - Works instantaneously online or offline: real-time SVG `<clipPath>` dual-curve payoff diagram (`-35%..+35%` spot shock × Catalyst YES/NO), bit-identical `BigInt` Solana Risk Firewall simulator, live Solana Devnet RPC slot telemetry, and live Hyperliquid × Polymarket structured collar scanner.

## Quickstart

```bash
# 1. Run Solana Rust Risk-Firewall, Processor & Settlement unit tests (0 warnings)
cd programs/tailcollar && cargo test -- --nocapture

# 2. Build deployable Solana SBF bytecode (.so)
cargo-build-sbf

# 3. Run Python parity, 200-regime invariant, and 10,000-path Jump-Diffusion MC tests
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
ruff check tailcollar_engine tests
pytest -v

# 4. Refresh live snapshot (Hyperliquid + Polymarket + Solana Devnet RPC)
tailcollar-sim --live --out docs/data/tailcollar_live_snapshot.json
```
