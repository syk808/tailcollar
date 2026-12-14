# TailCollar — Solana Guarded Prediction-Perp Structured Hedge Protocol

**Live Interactive Terminal**: https://syk808.github.io/tailcollar/
**Solana Devnet Program**: [`DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL`](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet)
**Target Track**: Colosseum Eternal (Solana Ecosystem · DeFi / Prediction-Perp Risk Infrastructure)

TailCollar lets perpetual futures traders and autonomous rebalancing agents pair **perpetual exposure** with **opposite-polarity binary prediction-market tail protection** inside a non-custodial **Solana PDA Vault** guarded by a deterministic, overflow-checked **`u128` On-Chain Risk Firewall**.

## Live Solana Devnet Proofs (`v0.2.0`)

| Artifact | On-Chain Address / Signature | Proof |
|---|---|---|
| **Solana SBF Program (`105 KB`, Pyth-Pinned `v0.2.0`)** | `DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL` | [Explorer](https://explorer.solana.com/address/DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL?cluster=devnet) |
| **In-Place v0.2 SBF Upgrade Tx** | `3LTSogCwT9Wr...NesXwhaUru` | [Explorer Tx](https://explorer.solana.com/tx/3LTSogCwT9WrwfZGKmjpUwHJPnBZAgjQwK3yKXjdk4EXEAqBUi9TAd735ZbjriUpbfUckgUQYWtf9cNesXwhaUru?cluster=devnet) |
| **Pyth-Pinned Vault PDA (`vault_id=2`, 224B, SOL/USD)** | `Ak6xirA4RhAFFfQvN694WVUh7ysyBgArUxxaEmmcs4zY` | [Explorer](https://explorer.solana.com/address/Ak6xirA4RhAFFfQvN694WVUh7ysyBgArUxxaEmmcs4zY?cluster=devnet) |
| **Live Pyth `ExecutePythGuardedRebalance` Tx** | `7gHoUVhFvic2...fC1tiJFT` | [Explorer Tx](https://explorer.solana.com/tx/7gHoUVhFvic2xoQn2vRXstMRefix18MzPiD7R476LRFiDipVikonCAw8gDVBF9sv4iVbijXH4HeQW34fC1tiJFT?cluster=devnet) · [Pyth SOL/USD](https://explorer.solana.com/address/7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE?cluster=devnet) |
| **Live Pyth `SettlePythEventEpoch` Tx** | `2kTcFRWfbbzV...DRBei3Yh3P` | [Explorer Tx](https://explorer.solana.com/tx/2kTcFRWfbbzVnuuYv6trYNyQcyaiZojh65P4Midn7E3TCgmGkPJsxjjxV2EetBPa74dBWs522GbwF8DRBei3Yh3P?cluster=devnet) |
| **Live Runtime Firewall Rejections** | Unhedged -> `6014` · Double Rebalance -> `6017` · Legacy Bypass on Pyth Vault -> `6019` · Pre-Entry Pyth Replay -> `6009` | Verified via Devnet `simulateTransaction` |

## Core Architecture

1. **Solana Native Rust Program (`programs/tailcollar/`)**:
   - Deterministic PDA vault (`["tailcollar", authority, vault_id_le]`, 224 bytes, `TCLRVLT2` discriminator, immune to 1-lamport pre-funded PDA griefing via `transfer + allocate + assign` fallback).
   - **Vault-Pinned Pyth Receiver `PriceUpdateV2` Verifier (`programs/tailcollar/src/pyth.rs`)**: Each Pyth vault immutably pins `pyth_feed_id` and `max_pyth_conf_bps` in PDA state (locked while a position is open) and blocks legacy non-Pyth instructions (`6019`). `ExecutePythGuardedRebalance` & `SettlePythEventEpoch` enforce Pyth Receiver ownership, Anchor discriminator, `VerificationLevel::Full` quorum (`6019`), exact 32-byte `feed_id` match (`6020`), integer confidence width (`6021`), bounded `+10s` Solana-clock skew tolerance, and strict post-entry settlement (`publish_time > last_rebalance_ts`, blocking pre-entry replay with `6009`).
   - **Strict Epoch Accounting Discipline**: Blocks a second `ExecuteGuardedRebalance` or mid-position risk-bound mutation (`EpochNotSettled = 6017`) until the active epoch settles cleanly via `SettleEventEpoch` / `SettlePythEventEpoch` (and rejects empty-vault settlement via `NoActivePosition = 6018`).
   - **Pure `u128` Risk Firewall Invariants (`programs/tailcollar/src/risk.rs`)**: Zero floating-point math enforcing circuit breaker (`6002`), strict positive fresh timestamps rejecting stale/zero/negative (`6009`) and future-spoofed (`6010`) feeds, slippage cap (`6011`), leverage cap (`6012`), ceiling-rounded hedge budget (`6013`), and the **Jump-VaR Conservation Law (`6014`)**.
2. **Closed-Form Optimal Event-Collar Solver, Basis-Risk Stress Engine & Autonomous Keeper (`tailcollar_engine/`)**:
   - Bit-exact Python integer mirrors of BOTH `risk.rs` AND `pyth.rs` verified against Rust unit tests (`6002..6021`).
   - **Imperfect-Correlation / Basis-Risk Engine (`correlation.py`)**: Evaluates 10,000-path correlated jump-diffusion stress across $\rho \in [0.35, 1.00]$ using exact Fréchet–Hoeffding bivariate Bernoulli joint probabilities, quantifying basis-miss probability $P(\text{Jump}=1, \text{Event}=0)$ and residual CVaR(99%).
   - **Fail-Closed Autonomous Keeper CLI (`tailcollar-keeper`)**: Polls live Solana Devnet Pyth `PriceUpdateV2`, live Vault PDA collateral, Hyperliquid perps, and active (>24h) strictly opposite-polarity Polymarket catalysts, emitting deterministic 21-byte Borsh `ExecutePythGuardedRebalance` payloads (failing closed on any oracle or polarity violation).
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
