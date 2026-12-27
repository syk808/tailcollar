//! TailCollar — Solana Guarded Prediction-Perp Structured Event-Collar Program.

#![allow(unexpected_cfgs)]

pub mod basket;
pub mod drift_cpi;
pub mod error;
pub mod instruction;
pub mod processor;
pub mod pyth;
pub mod risk;
pub mod state;

#[cfg(not(feature = "no-entrypoint"))]
use solana_program::{
    account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, pubkey::Pubkey,
};

#[cfg(not(feature = "no-entrypoint"))]
entrypoint!(process_entrypoint);

#[cfg(not(feature = "no-entrypoint"))]
pub fn process_entrypoint(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    processor::process_instruction(program_id, accounts, instruction_data)
}

#[cfg(test)]
mod tests {
    use super::error::TailCollarError;
    use super::instruction::TailCollarInstruction;
    use super::processor::process_instruction;
    use super::pyth::{
        parse_and_verify_pyth_data, verify_pyth_settlement_timestamp,
        PRICE_UPDATE_V2_DISCRIMINATOR, PYTH_RECEIVER_PROGRAM_ID, SOL_USD_FEED_ID,
    };
    use super::risk::{
        check_guarded_rebalance, check_oracle_freshness_with_skew, settle_epoch_collateral,
        validate_policy_params,
    };
    use super::state::{VaultPolicy, VAULT_DISCRIMINATOR};
    use borsh::BorshDeserialize;
    use solana_program::{account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey};

    fn sample_vault() -> VaultPolicy {
        VaultPolicy {
            discriminator: VAULT_DISCRIMINATOR,
            authority: Pubkey::new_unique(),
            keeper: Pubkey::new_unique(),
            oracle_authority: Pubkey::new_unique(),
            vault_id: 1,
            collateral_usdc_e6: 100_000_000_000, // 100,000 USDC
            perp_notional_e6: 0,
            event_hedge_shares_e6: 0,
            hedge_entry_prob_bps: 0,
            max_leverage_bps: 30_000,     // 3.00x max leverage
            max_jump_var_bps: 1_500,      // 15.00% max tail loss (15,000 USDC)
            max_hedge_budget_bps: 1_000,  // 10.00% max hedge budget (10,000 USDC)
            max_oracle_staleness_sec: 60, // 60s oracle freshness
            max_slippage_bps: 50,         // 0.50% max slippage
            jump_shock_bps: 1_800,        // 18.00% adverse spot crash if catalyst hits
            last_spot_e6: 0,
            last_event_prob_bps: 0,
            last_rebalance_ts: 0,
            paused: false,
            rebalance_count: 0,
            settled_epochs: 0,
            pyth_feed_id: [0u8; 32],
            max_pyth_conf_bps: 0,
            bump: 255,
        }
    }

    #[test]
    fn test_vault_serialized_length_matches_constant() {
        let v = sample_vault();
        let bytes = borsh::to_vec(&v).unwrap();
        assert_eq!(bytes.len(), VaultPolicy::LEN);
        let decoded = VaultPolicy::try_from_slice(&bytes).unwrap();
        assert_eq!(decoded, v);
    }

    #[test]
    fn test_valid_guarded_event_collar_passes_firewall() {
        let v = sample_vault();
        let res = check_guarded_rebalance(
            &v,
            200_000_000_000,
            26_000_000_000,
            60_000_000,
            1_800,
            1_700_000_000,
            1_700_000_025,
            25,
        )
        .expect("properly hedged collar must pass firewall");

        assert_eq!(res.leverage_bps, 20_000);
        assert_eq!(res.hedge_cost_e6, 4_680_000_000);
        assert_eq!(res.perp_jump_loss_e6, 36_000_000_000);
        assert_eq!(res.net_tail_loss_e6, 14_680_000_000);
        assert_eq!(res.net_tail_loss_bps, 1_468);
    }

    #[test]
    fn test_unsettled_epoch_blocks_second_rebalance_and_empty_settle_blocked() {
        let mut v = sample_vault();
        // Empty vault cannot settle
        assert_eq!(
            settle_epoch_collateral(&v, 60_000_000, false),
            Err(TailCollarError::NoActivePosition)
        );
        // Active position blocks second rebalance until settled (prevents PnL/cost wipeout!)
        v.perp_notional_e6 = 200_000_000_000;
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1_000, 1_010, 10),
            Err(TailCollarError::EpochNotSettled)
        );
    }

    #[test]
    fn test_all_adversarial_firewall_rejections_and_negative_timestamps() {
        let mut v = sample_vault();

        // 0. Unhedged perp breaches Jump-VaR
        assert_eq!(
            check_guarded_rebalance(&v, 200_000_000_000, 0, 60_000_000, 1_800, 1_000, 1_010, 10),
            Err(TailCollarError::JumpVarLimitExceeded)
        );
        // 1. Over-leverage (3.5x > 3.0x)
        assert_eq!(
            check_guarded_rebalance(&v, 350_000_000_000, 40_000_000_000, 60_000_000, 1_800, 1_000, 1_010, 10),
            Err(TailCollarError::LeverageLimitExceeded)
        );
        // 2. Stale / zero / negative / i64::MIN oracle timestamps all return StaleOracleTimestamp
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1_000, 1_061, 10),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, -10, 20, 10),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, i64::MIN, 1_000, 10),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        // 3. Future-dated spoofed oracle timestamp
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1_050, 1_000, 10),
            Err(TailCollarError::FutureOracleTimestamp)
        );
        // 4. Slippage spike (51 bps > 50 bps)
        assert_eq!(
            check_guarded_rebalance(&v, 100_000_000_000, 10_000_000_000, 60_000_000, 1_800, 1_000, 1_010, 51),
            Err(TailCollarError::SlippageLimitExceeded)
        );
        // 5. Hedge budget exceeded (cost > 10,000 USDC)
        assert_eq!(
            check_guarded_rebalance(&v, 200_000_000_000, 70_000_000_000, 60_000_000, 2_000, 1_000, 1_010, 10),
            Err(TailCollarError::HedgeBudgetExceeded)
        );
        // 6. Invalid probability (0 or 10000)
        assert_eq!(
            check_guarded_rebalance(&v, 50_000_000_000, 0, 60_000_000, 0, 1_000, 1_010, 10),
            Err(TailCollarError::InvalidEventProbability)
        );
        assert_eq!(
            check_guarded_rebalance(&v, 50_000_000_000, 0, 60_000_000, 10_000, 1_000, 1_010, 10),
            Err(TailCollarError::InvalidEventProbability)
        );
        // 7. Emergency circuit breaker paused
        v.paused = true;
        assert_eq!(
            check_guarded_rebalance(&v, 50_000_000_000, 0, 60_000_000, 1_800, 1_000, 1_010, 10),
            Err(TailCollarError::VaultPaused)
        );
    }

    #[test]
    fn test_long_and_short_perp_epoch_settlement_tail_protection() {
        // LONG 2.0x perp + 26k bearish tail shares @ 18%
        let mut v_long = sample_vault();
        v_long.perp_notional_e6 = 200_000_000_000;
        v_long.event_hedge_shares_e6 = 26_000_000_000;
        v_long.hedge_entry_prob_bps = 1_800;
        v_long.last_spot_e6 = 100_000_000;

        assert_eq!(settle_epoch_collateral(&v_long, 82_000_000, true).unwrap(), 85_320_000_000);
        assert_eq!(settle_epoch_collateral(&v_long, 115_000_000, false).unwrap(), 125_320_000_000);
        assert_eq!(settle_epoch_collateral(&v_long, 40_000_000, false).unwrap(), 0);

        // SHORT 2.0x perp (-200k) + 26k bullish squeeze tail shares @ 18%
        let mut v_short = sample_vault();
        v_short.perp_notional_e6 = -200_000_000_000;
        v_short.event_hedge_shares_e6 = 26_000_000_000;
        v_short.hedge_entry_prob_bps = 1_800;
        v_short.last_spot_e6 = 100_000_000;

        // Squeeze crash against short (+18% rally to $118) while bullish catalyst fires:
        // Perp PnL = -36,000 USDC; Hedge net = +21,320 USDC => Equity = 85,320 USDC!
        assert_eq!(settle_epoch_collateral(&v_short, 118_000_000, true).unwrap(), 85_320_000_000);
        // Favorable drop (-15% to $85) without catalyst: +30,000 - 4,680 = 125,320 USDC!
        assert_eq!(settle_epoch_collateral(&v_short, 85_000_000, false).unwrap(), 125_320_000_000);
    }

    #[test]
    fn test_processor_enforces_oracle_cosigner_and_policy_lock_mid_position() {
        let program_id = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let keeper = Pubkey::new_unique();
        let oracle = Pubkey::new_unique();
        let rogue = Pubkey::new_unique();
        let (pda, bump) = VaultPolicy::derive_pda(&program_id, &authority, 7);

        let mut vault = sample_vault();
        vault.authority = authority;
        vault.keeper = keeper;
        vault.oracle_authority = oracle;
        vault.vault_id = 7;
        vault.bump = bump;
        vault.perp_notional_e6 = 200_000_000_000; // active position!
        vault.last_spot_e6 = 100_000_000;

        let mut data = borsh::to_vec(&vault).unwrap();
        let mut auth_lamports = 1_000_000u64;
        let mut pda_lamports = 1_000_000u64;
        let mut rogue_lamports = 1_000_000u64;
        let mut empty1 = [];
        let mut empty2 = [];
        let sys_owner = solana_program::pubkey::Pubkey::default();

        // 1. UpdatePolicy changing risk bounds mid-position MUST fail with EpochNotSettled
        let bad_update = borsh::to_vec(&TailCollarInstruction::UpdatePolicy {
            keeper,
            oracle_authority: oracle,
            max_leverage_bps: 30_000,
            max_jump_var_bps: 1_500,
            max_hedge_budget_bps: 1_000,
            max_oracle_staleness_sec: 60,
            max_slippage_bps: 50,
            jump_shock_bps: 100, // attempting to weaken shock parameter mid-position!
            pyth_feed_id: [0u8; 32],
            max_pyth_conf_bps: 0,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut auth_lamports, &mut empty1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut pda_lamports, &mut data, &program_id, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &bad_update).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::EpochNotSettled));
        }

        // 2. SettleEventEpoch without authentic oracle_authority signer MUST fail with Unauthorized
        let settle_ix = borsh::to_vec(&TailCollarInstruction::SettleEventEpoch {
            realized_spot_e6: 90_000_000,
            event_occurred: false,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut auth_lamports, &mut empty1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut pda_lamports, &mut data, &program_id, false, 0),
                AccountInfo::new(&rogue, true, false, &mut rogue_lamports, &mut empty2, &sys_owner, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &settle_ix).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::Unauthorized));
        }

        // 3. SettleEventEpoch WITH authentic oracle_authority succeeds and clears position
        let mut oracle_lamports = 1_000_000u64;
        let mut empty3 = [];
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut auth_lamports, &mut empty1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut pda_lamports, &mut data, &program_id, false, 0),
                AccountInfo::new(&oracle, true, false, &mut oracle_lamports, &mut empty3, &sys_owner, false, 0),
            ];
            process_instruction(&program_id, &accounts, &settle_ix).expect("valid dual-signed settle must pass");
        }
        let updated = VaultPolicy::try_from_slice(&data).unwrap();
        assert_eq!(updated.perp_notional_e6, 0);
        assert_eq!(updated.collateral_usdc_e6, 80_000_000_000);
        assert_eq!(updated.settled_epochs, 1);

        // 4. Policy bounds validation sanity
        assert!(validate_policy_params(30_000, 1_500, 1_000, 60, 50, 1_800).is_ok());
        assert_eq!(
            validate_policy_params(30_000, 6_000, 1_000, 60, 50, 1_800),
            Err(TailCollarError::InvalidPolicyParams)
        );
    }

    fn build_pyth_v2_bytes(
        ver_level: u8,
        feed_id: [u8; 32],
        price: i64,
        conf: u64,
        expo: i32,
        publish_time: i64,
        posted_slot: u64,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 134];
        buf[0..8].copy_from_slice(&PRICE_UPDATE_V2_DISCRIMINATOR);
        buf[40] = ver_level;
        buf[41..73].copy_from_slice(&feed_id);
        buf[73..81].copy_from_slice(&price.to_le_bytes());
        buf[81..89].copy_from_slice(&conf.to_le_bytes());
        buf[89..93].copy_from_slice(&expo.to_le_bytes());
        buf[93..101].copy_from_slice(&publish_time.to_le_bytes());
        buf[125..133].copy_from_slice(&posted_slot.to_le_bytes());
        buf
    }

    #[test]
    fn test_pyth_price_update_v2_parser_and_attack_rejections() {
        // Exact real Solana Devnet SOL/USD quote format: $57.952603 (expo = -8, conf = $0.014688)
        let valid_bytes = build_pyth_v2_bytes(
            1,
            SOL_USD_FEED_ID,
            5_795_260_300,
            1_468_798,
            -8,
            1_797_224_181,
            532_835_000,
        );
        let q = parse_and_verify_pyth_data(
            &PYTH_RECEIVER_PROGRAM_ID,
            &valid_bytes,
            &SOL_USD_FEED_ID,
            100,
        )
        .expect("valid Pyth PriceUpdateV2 must decode cleanly");
        assert_eq!(q.spot_price_e6, 57_952_603);
        assert_eq!(q.publish_time, 1_797_224_181);
        assert_eq!(q.conf_bps, 3); // ceil(0.0253% -> 3 bps)
        assert_eq!(q.posted_slot, 532_835_000);

        // Positive scaling path (expo = -4 -> scale_exp = +2)
        let expo_neg4 = build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 579_526, 100, -4, 1_797_224_181, 1);
        let q2 = parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &expo_neg4, &SOL_USD_FEED_ID, 50).unwrap();
        assert_eq!(q2.spot_price_e6, 57_952_600);

        // Attack A: Forged account owner (not official Pyth Receiver) -> InvalidPythOracle (6019)
        let rogue_owner = Pubkey::new_unique();
        assert_eq!(
            parse_and_verify_pyth_data(&rogue_owner, &valid_bytes, &SOL_USD_FEED_ID, 100),
            Err(TailCollarError::InvalidPythOracle)
        );

        // Attack B: Partial guardian verification (ver_level = 0) -> InvalidPythOracle (6019)
        let partial = build_pyth_v2_bytes(0, SOL_USD_FEED_ID, 5_795_260_300, 1_468_798, -8, 1_797_224_181, 1);
        assert_eq!(
            parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &partial, &SOL_USD_FEED_ID, 100),
            Err(TailCollarError::InvalidPythOracle)
        );

        // Attack C: Wrong feed_id substitution (e.g. ETH feed into SOL vault) -> OracleFeedMismatch (6020)
        let wrong_feed = [0xAA; 32];
        assert_eq!(
            parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &valid_bytes, &wrong_feed, 100),
            Err(TailCollarError::OracleFeedMismatch)
        );

        // Attack D: Wide confidence interval (2.0% conf vs 1.0% cap) -> OracleConfidenceTooWide (6021)
        let wide_conf = build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 5_795_260_300, 116_000_000, -8, 1_797_224_181, 1);
        assert_eq!(
            parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &wide_conf, &SOL_USD_FEED_ID, 100),
            Err(TailCollarError::OracleConfidenceTooWide)
        );

        // Attack E: Disabled/excessive max_conf_bps (0 or > 500) -> OracleConfidenceTooWide (6021)
        assert_eq!(
            parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &valid_bytes, &SOL_USD_FEED_ID, 0),
            Err(TailCollarError::OracleConfidenceTooWide)
        );
        assert_eq!(
            parse_and_verify_pyth_data(&PYTH_RECEIVER_PROGRAM_ID, &valid_bytes, &SOL_USD_FEED_ID, 600),
            Err(TailCollarError::OracleConfidenceTooWide)
        );
    }

    #[test]
    fn test_processor_rejects_forged_pyth_account_before_clock() {
        let program_id = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let oracle = Pubkey::new_unique();
        let pyth_key = Pubkey::new_unique();
        let rogue_owner = Pubkey::new_unique();
        let (pda, bump) = VaultPolicy::derive_pda(&program_id, &authority, 9);

        let mut vault = sample_vault();
        vault.authority = authority;
        vault.keeper = authority;
        vault.oracle_authority = oracle;
        vault.vault_id = 9;
        vault.pyth_feed_id = SOL_USD_FEED_ID;
        vault.max_pyth_conf_bps = 100;
        vault.bump = bump;

        let mut data = borsh::to_vec(&vault).unwrap();
        let mut pyth_bytes = build_pyth_v2_bytes(1, SOL_USD_FEED_ID, 5_795_260_300, 1_468_798, -8, 1_797_224_181, 1);
        let mut wrong_feed_bytes = build_pyth_v2_bytes(1, [0xBB; 32], 47_000_00000000, 1_000_000, -8, 1_797_224_181, 1);
        let mut l1 = 1_000_000u64;
        let mut l2 = 1_000_000u64;
        let mut l3 = 1_000_000u64;
        let mut l4 = 1_000_000u64;
        let mut e1 = [];
        let mut e3 = [];
        let sys_owner = Pubkey::default();

        // 1. Legacy SettleEventEpoch & ExecuteGuardedRebalance MUST be blocked on Pyth-pinned vault!
        let legacy_settle = borsh::to_vec(&TailCollarInstruction::SettleEventEpoch {
            realized_spot_e6: 50_000_000,
            event_occurred: true,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut l1, &mut e1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut l2, &mut data, &program_id, false, 0),
                AccountInfo::new(&oracle, true, false, &mut l3, &mut e3, &sys_owner, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &legacy_settle).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::InvalidPythOracle));
        }

        // 2. Forged Pyth owner rejected on ExecutePythGuardedRebalance (6019)
        let ix_data = borsh::to_vec(&TailCollarInstruction::ExecutePythGuardedRebalance {
            target_perp_notional_e6: 200_000_000_000,
            target_hedge_shares_e6: 26_000_000_000,
            event_prob_bps: 1_800,
            quoted_slippage_bps: 20,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut l1, &mut e1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut l2, &mut data, &program_id, false, 0),
                AccountInfo::new(&oracle, true, false, &mut l3, &mut e3, &sys_owner, false, 0),
                AccountInfo::new(&pyth_key, false, false, &mut l4, &mut pyth_bytes, &rogue_owner, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &ix_data).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::InvalidPythOracle));
        }

        // 3. Wrong feed_id substitution rejected on SettlePythEventEpoch (6020) — proves vault-pinned feed!
        let settle_pyth_ix = borsh::to_vec(&TailCollarInstruction::SettlePythEventEpoch {
            event_occurred: true,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut l1, &mut e1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut l2, &mut data, &program_id, false, 0),
                AccountInfo::new(&oracle, true, false, &mut l3, &mut e3, &sys_owner, false, 0),
                AccountInfo::new(&pyth_key, false, false, &mut l4, &mut wrong_feed_bytes, &PYTH_RECEIVER_PROGRAM_ID, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &settle_pyth_ix).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::OracleFeedMismatch));
        }

        // 4. Positive clock-skew tolerance (+10s accepted, +11s rejected) + pre-entry replay rejected!
        assert!(check_oracle_freshness_with_skew(1_700_000_010, 1_700_000_000, 60, 10).is_ok());
        assert_eq!(
            check_oracle_freshness_with_skew(1_700_000_011, 1_700_000_000, 60, 10),
            Err(TailCollarError::FutureOracleTimestamp)
        );
        // Pre-entry replay: publish_time <= last_rebalance_ts MUST fail with StaleOracleTimestamp (6009)
        assert_eq!(
            verify_pyth_settlement_timestamp(1_700_000_000, 1_700_000_000, 1_700_000_015, 60),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        assert_eq!(
            verify_pyth_settlement_timestamp(1_699_999_990, 1_700_000_000, 1_700_000_015, 60),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        assert!(verify_pyth_settlement_timestamp(1_700_000_012, 1_700_000_000, 1_700_000_015, 60).is_ok());
    }

    #[test]
    fn test_v03_multi_catalyst_basket_firewall_concentration_and_settlement() {
        use super::basket::{
            check_guarded_basket_rebalance_with_skew, settle_basket_epoch_collateral,
            validate_basket_policy_params, BasketPolicy, CatalystLeg, CatalystLegInput,
            BASKET_DISCRIMINATOR, MAX_BASKET_LEGS,
        };

        let mut basket = BasketPolicy {
            discriminator: BASKET_DISCRIMINATOR,
            authority: Pubkey::new_unique(),
            keeper: Pubkey::new_unique(),
            oracle_authority: Pubkey::new_unique(),
            basket_id: 1,
            collateral_usdc_e6: 100_000_000_000, // $100k USDC
            perp_notional_e6: 0,
            active_leg_count: 0,
            legs: [CatalystLeg::default(); MAX_BASKET_LEGS],
            max_leverage_bps: 30_000,     // 3.00x
            max_jump_var_bps: 1_500,      // 15.00% max tail loss
            max_hedge_budget_bps: 1_000,  // 10.00% max hedge budget
            max_single_leg_bps: 5_500,    // max 55% in any single catalyst leg
            max_oracle_staleness_sec: 60,
            max_slippage_bps: 50,
            jump_shock_bps: 1_800,
            drift_market_index: 0,
            drift_user: Pubkey::default(),
            last_spot_e6: 0,
            last_rebalance_ts: 0,
            paused: false,
            rebalance_count: 0,
            settled_epochs: 0,
            pyth_feed_id: SOL_USD_FEED_ID,
            max_pyth_conf_bps: 100,
            bump: 254,
        };

        // 0. Exact Borsh length matches BasketPolicy::LEN (297 bytes)
        let bytes = borsh::to_vec(&basket).unwrap();
        assert_eq!(bytes.len(), BasketPolicy::LEN);
        assert_eq!(BasketPolicy::LEN, 297);
        assert_eq!(BasketPolicy::try_from_slice(&bytes).unwrap(), basket);
        assert!(validate_basket_policy_params(30_000, 1_500, 1_000, 5_500, 60, 50, 1_800).is_ok());
        assert_eq!(
            validate_basket_policy_params(30_000, 1_500, 1_000, 4_000, 60, 50, 1_800),
            Err(TailCollarError::InvalidPolicyParams)
        );

        // 1. Valid 3-catalyst diversified basket covering 2.5x long ($250k => $45k jump loss)
        //    Legs: $18k @ 18% (w=85%), $15k @ 14% (w=80%), $13k @ 12% (w=75%)
        //    Eff gross = 15,300 + 12,000 + 9,750 = 37,050; max_eff_conc = ceil(15300/37050*10000) = 4130 <= 5500
        let valid_legs = vec![
            CatalystLegInput { shares_e6: 18_000_000_000, event_prob_bps: 1_800, coverage_weight_bps: 8_500 },
            CatalystLegInput { shares_e6: 15_000_000_000, event_prob_bps: 1_400, coverage_weight_bps: 8_000 },
            CatalystLegInput { shares_e6: 13_000_000_000, event_prob_bps: 1_200, coverage_weight_bps: 7_500 },
        ];
        let chk = check_guarded_basket_rebalance_with_skew(
            &basket,
            250_000_000_000,
            &valid_legs,
            58_000_000,
            1_700_000_000,
            1_700_000_010,
            20,
            10,
        )
        .expect("diversified 3-leg basket must pass firewall");
        assert_eq!(chk.total_shares_e6, 46_000_000_000);
        assert_eq!(chk.total_hedge_cost_e6, 6_900_000_000);
        assert_eq!(chk.effective_gross_payout_e6, 37_050_000_000);
        assert_eq!(chk.net_tail_loss_e6, 14_850_000_000);
        assert_eq!(chk.net_tail_loss_bps, 1_485);
        assert_eq!(chk.max_leg_concentration_bps, 4_130);

        // 2. Attack A: 1-leg concentration bypass (100% > 55% cap) -> LegConcentrationExceeded (6022)
        let one_leg = vec![
            CatalystLegInput { shares_e6: 50_000_000_000, event_prob_bps: 1_400, coverage_weight_bps: 9_000 },
        ];
        assert_eq!(
            check_guarded_basket_rebalance_with_skew(
                &basket, 250_000_000_000, &one_leg, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10
            ),
            Err(TailCollarError::LegConcentrationExceeded)
        );

        // 3. Attack B: Dummy-leg dilution (negative/zero yield leg w <= p) -> InvalidBasketParams (6023)
        let dummy_legs = vec![
            CatalystLegInput { shares_e6: 42_000_000_000, event_prob_bps: 1_500, coverage_weight_bps: 9_000 },
            CatalystLegInput { shares_e6: 35_000_000_000, event_prob_bps: 100, coverage_weight_bps: 100 },
        ];
        assert_eq!(
            check_guarded_basket_rebalance_with_skew(
                &basket, 250_000_000_000, &dummy_legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10
            ),
            Err(TailCollarError::InvalidBasketParams)
        );

        // 4. Attack C: Effective-payout concentration breach (raw shares <= 55%, but eff payout 75% > 55%) -> 6022
        let eff_conc_legs = vec![
            CatalystLegInput { shares_e6: 30_000_000_000, event_prob_bps: 1_500, coverage_weight_bps: 9_000 },
            CatalystLegInput { shares_e6: 30_000_000_000, event_prob_bps: 1_500, coverage_weight_bps: 3_000 },
        ];
        assert_eq!(
            check_guarded_basket_rebalance_with_skew(
                &basket, 250_000_000_000, &eff_conc_legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10
            ),
            Err(TailCollarError::LegConcentrationExceeded)
        );

        // 5. Attack D: Low coverage weights (basis haircut forces Jump-VaR breach!) -> 6014
        let weak_basis_legs = vec![
            CatalystLegInput { shares_e6: 18_000_000_000, event_prob_bps: 1_800, coverage_weight_bps: 5_000 },
            CatalystLegInput { shares_e6: 15_000_000_000, event_prob_bps: 1_400, coverage_weight_bps: 5_000 },
            CatalystLegInput { shares_e6: 13_000_000_000, event_prob_bps: 1_200, coverage_weight_bps: 5_000 },
        ];
        assert_eq!(
            check_guarded_basket_rebalance_with_skew(
                &basket, 250_000_000_000, &weak_basis_legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10
            ),
            Err(TailCollarError::JumpVarLimitExceeded)
        );

        // 6. Attack E: Monotonic cross-epoch Pyth watermark prevents reopening with older quote -> 6009
        basket.last_rebalance_ts = 1_700_000_005;
        assert_eq!(
            check_guarded_basket_rebalance_with_skew(
                &basket, 250_000_000_000, &valid_legs, 58_000_000, 1_700_000_000, 1_700_000_010, 20, 10
            ),
            Err(TailCollarError::StaleOracleTimestamp)
        );
        basket.last_rebalance_ts = 0;

        // 7. Exact multi-leg settlement math: spot crashes -18% ($100 -> $82), legs 0 & 2 fire (mask = 0b101 = 5)
        basket.perp_notional_e6 = 250_000_000_000;
        basket.active_leg_count = 3;
        basket.last_spot_e6 = 100_000_000;
        for (i, l) in valid_legs.iter().enumerate() {
            basket.legs[i] = CatalystLeg {
                shares_e6: l.shares_e6,
                entry_prob_bps: l.event_prob_bps,
                coverage_weight_bps: l.coverage_weight_bps,
                reserved: 0,
            };
        }
        assert_eq!(settle_basket_epoch_collateral(&basket, 82_000_000, 0b101).unwrap(), 79_100_000_000);
        assert_eq!(
            settle_basket_epoch_collateral(&basket, 82_000_000, 0b1000),
            Err(TailCollarError::InvalidBasketParams)
        );

        // 8. Processor test for UpdateBasketPolicy: keeper rotation works mid-position, risk change blocked (6017)
        let program_id = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let new_keeper = Pubkey::new_unique();
        let oracle = Pubkey::new_unique();
        let (pda, bump) = BasketPolicy::derive_pda(&program_id, &authority, 7);
        basket.authority = authority;
        basket.oracle_authority = oracle;
        basket.basket_id = 7;
        basket.bump = bump;
        let mut pda_data = borsh::to_vec(&basket).unwrap();
        let mut l1 = 1_000_000u64;
        let mut l2 = 1_000_000u64;
        let mut e1 = [];
        let sys_owner = Pubkey::default();

        // Mid-position keeper rotation succeeds
        let ok_rot = borsh::to_vec(&TailCollarInstruction::UpdateBasketPolicy {
            keeper: new_keeper,
            oracle_authority: oracle,
            max_leverage_bps: basket.max_leverage_bps,
            max_jump_var_bps: basket.max_jump_var_bps,
            max_hedge_budget_bps: basket.max_hedge_budget_bps,
            max_single_leg_bps: basket.max_single_leg_bps,
            max_oracle_staleness_sec: basket.max_oracle_staleness_sec,
            max_slippage_bps: basket.max_slippage_bps,
            jump_shock_bps: basket.jump_shock_bps,
            drift_market_index: basket.drift_market_index,
            drift_user: basket.drift_user,
            pyth_feed_id: basket.pyth_feed_id,
            max_pyth_conf_bps: basket.max_pyth_conf_bps,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut l1, &mut e1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut l2, &mut pda_data, &program_id, false, 0),
            ];
            process_instruction(&program_id, &accounts, &ok_rot).expect("keeper rotation must succeed mid-position");
        }
        assert_eq!(BasketPolicy::try_from_slice(&pda_data).unwrap().keeper, new_keeper);

        // Mid-position risk weakening MUST fail with EpochNotSettled (6017)
        let bad_mut = borsh::to_vec(&TailCollarInstruction::UpdateBasketPolicy {
            keeper: new_keeper,
            oracle_authority: oracle,
            max_leverage_bps: basket.max_leverage_bps,
            max_jump_var_bps: basket.max_jump_var_bps,
            max_hedge_budget_bps: basket.max_hedge_budget_bps,
            max_single_leg_bps: 10_000, // trying to lift concentration cap mid-position!
            max_oracle_staleness_sec: basket.max_oracle_staleness_sec,
            max_slippage_bps: basket.max_slippage_bps,
            jump_shock_bps: basket.jump_shock_bps,
            drift_market_index: basket.drift_market_index,
            drift_user: basket.drift_user,
            pyth_feed_id: basket.pyth_feed_id,
            max_pyth_conf_bps: basket.max_pyth_conf_bps,
        })
        .unwrap();
        {
            let accounts = [
                AccountInfo::new(&authority, true, false, &mut l1, &mut e1, &sys_owner, false, 0),
                AccountInfo::new(&pda, false, true, &mut l2, &mut pda_data, &program_id, false, 0),
            ];
            let err = process_instruction(&program_id, &accounts, &bad_mut).unwrap_err();
            assert_eq!(err, ProgramError::from(TailCollarError::EpochNotSettled));
        }
    }

    #[test]
    fn test_v03_drift_v2_cpi_order_encoding_and_slippage_clamps() {
        use super::drift_cpi::{
            build_guarded_drift_order_params, encode_place_perp_order_ix_data,
            DriftMarketType, DriftOrderType, DriftPositionDirection,
            DRIFT_BIT_FLAGS_STANDARD_LIMIT, DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR,
        };

        // 2.5x LONG $250,000 SOL-PERP at $58.00 with 20 bps slippage cap (standard Limit, bit_flags=0)
        let long_p = build_guarded_drift_order_params(
            250_000_000_000,
            58_000_000,
            20,
            0,
            7,
            1_700_000_000,
            60,
        )
        .unwrap();
        assert_eq!(long_p.order_type, DriftOrderType::Limit);
        assert_eq!(long_p.market_type, DriftMarketType::Perp);
        assert_eq!(long_p.direction, DriftPositionDirection::Long);
        assert_eq!(long_p.base_asset_amount, 4_310_344_827_586);
        assert_eq!(long_p.price, 58_116_000);
        assert_eq!(long_p.bit_flags, DRIFT_BIT_FLAGS_STANDARD_LIMIT);
        assert_eq!(long_p.max_ts, Some(1_700_000_060));

        let raw = encode_place_perp_order_ix_data(&long_p).unwrap();
        assert_eq!(&raw[0..8], &DRIFT_PLACE_PERP_ORDER_DISCRIMINATOR);
        assert_eq!(raw.len(), 48); // 8-byte Anchor disc + 40-byte Borsh OrderParams (bit_flags=0, max_ts=Some)
        // Bit-exact byte parity with Python `tailcollar_engine/portfolio.py::build_guarded_drift_order`
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "45a15dca787e4cb901010007c2829294eb030000a0c77603000000000000000000013cf1536500000000000000000000"
        );

        let short_p = build_guarded_drift_order_params(
            -200_000_000_000,
            58_000_000,
            20,
            0,
            8,
            1_700_000_000,
            60,
        )
        .unwrap();
        assert_eq!(short_p.direction, DriftPositionDirection::Short);
        assert_eq!(short_p.price, 57_884_000);

        assert_eq!(
            build_guarded_drift_order_params(0, 58_000_000, 20, 0, 1, 1_700_000_000, 60),
            Err(TailCollarError::InvalidDriftCpi)
        );
    }
}
