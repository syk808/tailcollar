//! Solana instruction processor enforcing PDA ownership, dual-signer oracle attestation,
//! pre-funded PDA DoS immunity, epoch settlement discipline, and u128 Risk Firewall invariants.

#![allow(deprecated)]

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    msg,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    system_program,
    sysvar::Sysvar,
};

use crate::basket::{
    check_guarded_basket_rebalance_with_skew, settle_basket_epoch_collateral,
    validate_basket_policy_params, BasketPolicy, CatalystLeg, CatalystLegInput,
    BASKET_DISCRIMINATOR, BASKET_SEED, MAX_BASKET_LEGS,
};
use crate::drift_cpi::{
    build_guarded_drift_order_params, dispatch_drift_place_perp_order_cpi,
    encode_place_perp_order_ix_data,
};
use crate::error::TailCollarError;
use crate::instruction::TailCollarInstruction;
use crate::pyth::{
    parse_and_verify_pyth_data, verify_pyth_settlement_timestamp, MAX_ALLOWED_CONF_BPS,
    PYTH_MAX_FUTURE_SKEW_SEC,
};
use crate::risk::{
    check_guarded_rebalance, check_guarded_rebalance_with_skew, settle_epoch_collateral,
    validate_policy_params,
};
use crate::state::{VaultPolicy, VAULT_DISCRIMINATOR, VAULT_SEED};

fn validate_pyth_pin_config(pyth_feed_id: &[u8; 32], max_pyth_conf_bps: u16) -> Result<(), TailCollarError> {
    if *pyth_feed_id == [0u8; 32] {
        if max_pyth_conf_bps != 0 {
            return Err(TailCollarError::InvalidPolicyParams);
        }
    } else if max_pyth_conf_bps == 0 || max_pyth_conf_bps > MAX_ALLOWED_CONF_BPS {
        return Err(TailCollarError::InvalidPolicyParams);
    }
    Ok(())
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let ix = TailCollarInstruction::try_from_slice(instruction_data)
        .map_err(|_| ProgramError::from(TailCollarError::InvalidInstruction))?;

    match ix {
        TailCollarInstruction::InitializeVault {
            vault_id,
            keeper,
            oracle_authority,
            initial_collateral_e6,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            pyth_feed_id,
            max_pyth_conf_bps,
        } => process_initialize_vault(
            program_id,
            accounts,
            vault_id,
            keeper,
            oracle_authority,
            initial_collateral_e6,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            pyth_feed_id,
            max_pyth_conf_bps,
        ),
        TailCollarInstruction::UpdatePolicy {
            keeper,
            oracle_authority,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            pyth_feed_id,
            max_pyth_conf_bps,
        } => process_update_policy(
            program_id,
            accounts,
            keeper,
            oracle_authority,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            pyth_feed_id,
            max_pyth_conf_bps,
        ),
        TailCollarInstruction::SetPaused { paused } => {
            process_set_paused(program_id, accounts, paused)
        }
        TailCollarInstruction::ExecuteGuardedRebalance {
            target_perp_notional_e6,
            target_hedge_shares_e6,
            spot_price_e6,
            event_prob_bps,
            oracle_publish_ts,
            quoted_slippage_bps,
        } => process_execute_rebalance(
            program_id,
            accounts,
            target_perp_notional_e6,
            target_hedge_shares_e6,
            spot_price_e6,
            event_prob_bps,
            oracle_publish_ts,
            quoted_slippage_bps,
        ),
        TailCollarInstruction::SettleEventEpoch {
            realized_spot_e6,
            event_occurred,
        } => process_settle_epoch(program_id, accounts, realized_spot_e6, event_occurred),
        TailCollarInstruction::ExecutePythGuardedRebalance {
            target_perp_notional_e6,
            target_hedge_shares_e6,
            event_prob_bps,
            quoted_slippage_bps,
        } => process_execute_pyth_rebalance(
            program_id,
            accounts,
            target_perp_notional_e6,
            target_hedge_shares_e6,
            event_prob_bps,
            quoted_slippage_bps,
        ),
        TailCollarInstruction::SettlePythEventEpoch { event_occurred } => {
            process_settle_pyth_epoch(program_id, accounts, event_occurred)
        }
        TailCollarInstruction::InitializeBasketVault {
            basket_id,
            keeper,
            oracle_authority,
            initial_collateral_e6,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_single_leg_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            drift_market_index,
            drift_user,
            pyth_feed_id,
            max_pyth_conf_bps,
        } => process_initialize_basket_vault(
            program_id,
            accounts,
            basket_id,
            keeper,
            oracle_authority,
            initial_collateral_e6,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_single_leg_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            drift_market_index,
            drift_user,
            pyth_feed_id,
            max_pyth_conf_bps,
        ),
        TailCollarInstruction::ExecutePythBasketRebalance {
            target_perp_notional_e6,
            legs,
            quoted_slippage_bps,
            user_order_id,
            dispatch_drift_cpi,
        } => process_execute_pyth_basket_rebalance(
            program_id,
            accounts,
            target_perp_notional_e6,
            &legs,
            quoted_slippage_bps,
            user_order_id,
            dispatch_drift_cpi,
        ),
        TailCollarInstruction::SettlePythBasketEpoch { outcomes_mask } => {
            process_settle_pyth_basket_epoch(program_id, accounts, outcomes_mask)
        }
        TailCollarInstruction::SetBasketPaused { paused } => {
            process_set_basket_paused(program_id, accounts, paused)
        }
        TailCollarInstruction::UpdateBasketPolicy {
            keeper,
            oracle_authority,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_single_leg_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            drift_market_index,
            drift_user,
            pyth_feed_id,
            max_pyth_conf_bps,
        } => process_update_basket_policy(
            program_id,
            accounts,
            keeper,
            oracle_authority,
            max_leverage_bps,
            max_jump_var_bps,
            max_hedge_budget_bps,
            max_single_leg_bps,
            max_oracle_staleness_sec,
            max_slippage_bps,
            jump_shock_bps,
            drift_market_index,
            drift_user,
            pyth_feed_id,
            max_pyth_conf_bps,
        ),
    }
}

fn load_verified_vault(program_id: &Pubkey, vault_ai: &AccountInfo) -> Result<VaultPolicy, ProgramError> {
    if vault_ai.owner != program_id {
        return Err(TailCollarError::InvalidPda.into());
    }
    let data = vault_ai.try_borrow_data()?;
    if data.len() < VaultPolicy::LEN || data[..8] != VAULT_DISCRIMINATOR {
        return Err(TailCollarError::VaultNotInitialized.into());
    }
    let vault = VaultPolicy::try_from_slice(&data[..VaultPolicy::LEN])
        .map_err(|_| ProgramError::from(TailCollarError::VaultNotInitialized))?;
    let (expected_pda, _) = VaultPolicy::derive_pda(program_id, &vault.authority, vault.vault_id);
    if *vault_ai.key != expected_pda {
        return Err(TailCollarError::InvalidPda.into());
    }
    Ok(vault)
}

fn save_vault(vault_ai: &AccountInfo, vault: &VaultPolicy) -> ProgramResult {
    let mut data = vault_ai.try_borrow_mut_data()?;
    vault
        .serialize(&mut &mut data[..VaultPolicy::LEN])
        .map_err(|_| ProgramError::AccountDataTooSmall)
}

#[allow(clippy::too_many_arguments)]
fn process_initialize_vault(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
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
    pyth_feed_id: [u8; 32],
    max_pyth_conf_bps: u16,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;
    let system_ai = next_account_info(acc_iter)?;

    if !authority_ai.is_signer {
        return Err(TailCollarError::Unauthorized.into());
    }
    if *system_ai.key != system_program::id() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if initial_collateral_e6 == 0 {
        return Err(TailCollarError::ZeroCollateral.into());
    }
    if oracle_authority == Pubkey::default() {
        return Err(TailCollarError::InvalidPolicyParams.into());
    }
    validate_policy_params(
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
    )?;
    validate_pyth_pin_config(&pyth_feed_id, max_pyth_conf_bps)?;

    let (expected_pda, bump) = VaultPolicy::derive_pda(program_id, authority_ai.key, vault_id);
    if *vault_ai.key != expected_pda {
        return Err(TailCollarError::InvalidPda.into());
    }
    if vault_ai.owner != &system_program::id() || !vault_ai.data_is_empty() {
        return Err(TailCollarError::VaultAlreadyInitialized.into());
    }

    let rent = Rent::get()?;
    let min_lamports = rent.minimum_balance(VaultPolicy::LEN);
    let vault_id_le = vault_id.to_le_bytes();
    let seeds: &[&[u8]] = &[VAULT_SEED, authority_ai.key.as_ref(), &vault_id_le, &[bump]];

    // Pre-funded PDA DoS immunity: if attacker sent >=1 lamport to predictable PDA,
    // top up missing rent via transfer + allocate + assign instead of failing `create_account`.
    let existing_lamports = vault_ai.lamports();
    if existing_lamports == 0 {
        invoke_signed(
            &system_instruction::create_account(
                authority_ai.key,
                vault_ai.key,
                min_lamports,
                VaultPolicy::LEN as u64,
                program_id,
            ),
            &[authority_ai.clone(), vault_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
    } else {
        let shortfall = min_lamports.saturating_sub(existing_lamports);
        if shortfall > 0 {
            invoke_signed(
                &system_instruction::transfer(authority_ai.key, vault_ai.key, shortfall),
                &[authority_ai.clone(), vault_ai.clone(), system_ai.clone()],
                &[],
            )?;
        }
        invoke_signed(
            &system_instruction::allocate(vault_ai.key, VaultPolicy::LEN as u64),
            &[vault_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
        invoke_signed(
            &system_instruction::assign(vault_ai.key, program_id),
            &[vault_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
    }

    let vault = VaultPolicy {
        discriminator: VAULT_DISCRIMINATOR,
        authority: *authority_ai.key,
        keeper,
        oracle_authority,
        vault_id,
        collateral_usdc_e6: initial_collateral_e6,
        perp_notional_e6: 0,
        event_hedge_shares_e6: 0,
        hedge_entry_prob_bps: 0,
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
        last_spot_e6: 0,
        last_event_prob_bps: 0,
        last_rebalance_ts: 0,
        paused: false,
        rebalance_count: 0,
        settled_epochs: 0,
        pyth_feed_id,
        max_pyth_conf_bps,
        bump,
    };

    save_vault(vault_ai, &vault)?;
    msg!(
        "TailCollar: initialized vault_id={} coll={} max_lev_bps={} max_jvar_bps={}",
        vault_id,
        initial_collateral_e6,
        max_leverage_bps,
        max_jump_var_bps
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_update_policy(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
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
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if !authority_ai.is_signer || *authority_ai.key != vault.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    if oracle_authority == Pubkey::default() {
        return Err(TailCollarError::InvalidPolicyParams.into());
    }
    validate_policy_params(
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
    )?;
    validate_pyth_pin_config(&pyth_feed_id, max_pyth_conf_bps)?;

    let policy_changed = oracle_authority != vault.oracle_authority
        || max_leverage_bps != vault.max_leverage_bps
        || max_jump_var_bps != vault.max_jump_var_bps
        || max_hedge_budget_bps != vault.max_hedge_budget_bps
        || max_oracle_staleness_sec != vault.max_oracle_staleness_sec
        || max_slippage_bps != vault.max_slippage_bps
        || jump_shock_bps != vault.jump_shock_bps
        || pyth_feed_id != vault.pyth_feed_id
        || max_pyth_conf_bps != vault.max_pyth_conf_bps;

    // Allow rotating `keeper` anytime, but forbid changing risk bounds/oracle/Pyth pin mid-position
    if policy_changed && vault.has_open_position() {
        return Err(TailCollarError::EpochNotSettled.into());
    }

    vault.keeper = keeper;
    vault.oracle_authority = oracle_authority;
    vault.max_leverage_bps = max_leverage_bps;
    vault.max_jump_var_bps = max_jump_var_bps;
    vault.max_hedge_budget_bps = max_hedge_budget_bps;
    vault.max_oracle_staleness_sec = max_oracle_staleness_sec;
    vault.max_slippage_bps = max_slippage_bps;
    vault.jump_shock_bps = jump_shock_bps;
    vault.pyth_feed_id = pyth_feed_id;
    vault.max_pyth_conf_bps = max_pyth_conf_bps;

    save_vault(vault_ai, &vault)?;
    msg!("TailCollar: policy updated vault_id={}", vault.vault_id);
    Ok(())
}

fn process_set_paused(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    paused: bool,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if !authority_ai.is_signer || *authority_ai.key != vault.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    vault.paused = paused;
    save_vault(vault_ai, &vault)?;
    msg!("TailCollar: vault_id={} paused={}", vault.vault_id, paused);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_execute_rebalance(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    target_perp_notional_e6: i64,
    target_hedge_shares_e6: u64,
    spot_price_e6: u64,
    event_prob_bps: u16,
    oracle_publish_ts: i64,
    quoted_slippage_bps: u16,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let actor_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;
    let oracle_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if vault.is_pyth_pinned() {
        return Err(TailCollarError::InvalidPythOracle.into());
    }
    if !actor_ai.is_signer
        || (*actor_ai.key != vault.authority && *actor_ai.key != vault.keeper)
    {
        return Err(TailCollarError::Unauthorized.into());
    }
    // Independent oracle co-signature prevents rogue keeper from spoofing quotes/timestamps/slippage
    if !oracle_ai.is_signer || *oracle_ai.key != vault.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let clock = Clock::get()?;
    let check = check_guarded_rebalance(
        &vault,
        target_perp_notional_e6,
        target_hedge_shares_e6,
        spot_price_e6,
        event_prob_bps,
        oracle_publish_ts,
        clock.unix_timestamp,
        quoted_slippage_bps,
    )?;

    vault.perp_notional_e6 = target_perp_notional_e6;
    vault.event_hedge_shares_e6 = target_hedge_shares_e6;
    vault.hedge_entry_prob_bps = event_prob_bps;
    vault.last_spot_e6 = spot_price_e6;
    vault.last_event_prob_bps = event_prob_bps;
    vault.last_rebalance_ts = clock.unix_timestamp;
    vault.rebalance_count = vault.rebalance_count.saturating_add(1);

    save_vault(vault_ai, &vault)?;
    msg!(
        "TailCollar: guarded rebalance #{} OK | lev_bps={} hedge_cost={} net_jvar_bps={}",
        vault.rebalance_count,
        check.leverage_bps,
        check.hedge_cost_e6,
        check.net_tail_loss_bps
    );
    Ok(())
}

fn process_settle_epoch(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    realized_spot_e6: u64,
    event_occurred: bool,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;
    let oracle_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if vault.is_pyth_pinned() {
        return Err(TailCollarError::InvalidPythOracle.into());
    }
    if !authority_ai.is_signer || *authority_ai.key != vault.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    if !oracle_ai.is_signer || *oracle_ai.key != vault.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let new_collateral = settle_epoch_collateral(&vault, realized_spot_e6, event_occurred)?;
    vault.collateral_usdc_e6 = new_collateral;
    vault.perp_notional_e6 = 0;
    vault.event_hedge_shares_e6 = 0;
    vault.hedge_entry_prob_bps = 0;
    vault.last_spot_e6 = realized_spot_e6;
    vault.settled_epochs = vault.settled_epochs.saturating_add(1);

    save_vault(vault_ai, &vault)?;
    msg!(
        "TailCollar: settled epoch #{} event={} new_coll={}",
        vault.settled_epochs,
        event_occurred,
        new_collateral
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_execute_pyth_rebalance(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    target_perp_notional_e6: i64,
    target_hedge_shares_e6: u64,
    event_prob_bps: u16,
    quoted_slippage_bps: u16,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let actor_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;
    let oracle_ai = next_account_info(acc_iter)?;
    let pyth_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if !vault.is_pyth_pinned() {
        return Err(TailCollarError::InvalidPythOracle.into());
    }
    if !actor_ai.is_signer
        || (*actor_ai.key != vault.authority && *actor_ai.key != vault.keeper)
    {
        return Err(TailCollarError::Unauthorized.into());
    }
    if !oracle_ai.is_signer || *oracle_ai.key != vault.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let pyth_quote = {
        let pyth_data = pyth_ai.try_borrow_data()?;
        parse_and_verify_pyth_data(
            pyth_ai.owner,
            &pyth_data,
            &vault.pyth_feed_id,
            vault.max_pyth_conf_bps,
        )?
    };

    let clock = Clock::get()?;
    let check = check_guarded_rebalance_with_skew(
        &vault,
        target_perp_notional_e6,
        target_hedge_shares_e6,
        pyth_quote.spot_price_e6,
        event_prob_bps,
        pyth_quote.publish_time,
        clock.unix_timestamp,
        quoted_slippage_bps,
        PYTH_MAX_FUTURE_SKEW_SEC,
    )?;

    vault.perp_notional_e6 = target_perp_notional_e6;
    vault.event_hedge_shares_e6 = target_hedge_shares_e6;
    vault.hedge_entry_prob_bps = event_prob_bps;
    vault.last_spot_e6 = pyth_quote.spot_price_e6;
    vault.last_event_prob_bps = event_prob_bps;
    // Anchor entry watermark to max(clock, publish_time) so SettlePythEventEpoch strictly rejects pre-entry replay
    vault.last_rebalance_ts = clock.unix_timestamp.max(pyth_quote.publish_time);
    vault.rebalance_count = vault.rebalance_count.saturating_add(1);

    save_vault(vault_ai, &vault)?;
    msg!(
        "TailCollar: Pyth guarded rebalance #{} OK | spot_e6={} conf_bps={} lev_bps={} net_jvar_bps={}",
        vault.rebalance_count,
        pyth_quote.spot_price_e6,
        pyth_quote.conf_bps,
        check.leverage_bps,
        check.net_tail_loss_bps
    );
    Ok(())
}

fn process_settle_pyth_epoch(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    event_occurred: bool,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let vault_ai = next_account_info(acc_iter)?;
    let oracle_ai = next_account_info(acc_iter)?;
    let pyth_ai = next_account_info(acc_iter)?;

    let mut vault = load_verified_vault(program_id, vault_ai)?;
    if !vault.is_pyth_pinned() {
        return Err(TailCollarError::InvalidPythOracle.into());
    }
    if !authority_ai.is_signer || *authority_ai.key != vault.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    if !oracle_ai.is_signer || *oracle_ai.key != vault.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let pyth_quote = {
        let pyth_data = pyth_ai.try_borrow_data()?;
        parse_and_verify_pyth_data(
            pyth_ai.owner,
            &pyth_data,
            &vault.pyth_feed_id,
            vault.max_pyth_conf_bps,
        )?
    };

    let clock = Clock::get()?;
    verify_pyth_settlement_timestamp(
        pyth_quote.publish_time,
        vault.last_rebalance_ts,
        clock.unix_timestamp,
        vault.max_oracle_staleness_sec,
    )?;

    let new_collateral = settle_epoch_collateral(&vault, pyth_quote.spot_price_e6, event_occurred)?;
    vault.collateral_usdc_e6 = new_collateral;
    vault.perp_notional_e6 = 0;
    vault.event_hedge_shares_e6 = 0;
    vault.hedge_entry_prob_bps = 0;
    vault.last_spot_e6 = pyth_quote.spot_price_e6;
    vault.last_rebalance_ts = clock.unix_timestamp.max(pyth_quote.publish_time);
    vault.settled_epochs = vault.settled_epochs.saturating_add(1);

    save_vault(vault_ai, &vault)?;
    msg!(
        "TailCollar: Pyth settled epoch #{} spot_e6={} event={} new_coll={}",
        vault.settled_epochs,
        pyth_quote.spot_price_e6,
        event_occurred,
        new_collateral
    );
    Ok(())
}

fn load_verified_basket(
    program_id: &Pubkey,
    basket_ai: &AccountInfo,
) -> Result<BasketPolicy, ProgramError> {
    if basket_ai.owner != program_id {
        return Err(TailCollarError::InvalidPda.into());
    }
    let data = basket_ai.try_borrow_data()?;
    if data.len() < BasketPolicy::LEN || data[..8] != BASKET_DISCRIMINATOR {
        return Err(TailCollarError::VaultNotInitialized.into());
    }
    let basket = BasketPolicy::try_from_slice(&data[..BasketPolicy::LEN])
        .map_err(|_| ProgramError::from(TailCollarError::VaultNotInitialized))?;
    let (expected_pda, _) =
        BasketPolicy::derive_pda(program_id, &basket.authority, basket.basket_id);
    if *basket_ai.key != expected_pda {
        return Err(TailCollarError::InvalidPda.into());
    }
    Ok(basket)
}

fn save_basket(basket_ai: &AccountInfo, basket: &BasketPolicy) -> ProgramResult {
    let mut data = basket_ai.try_borrow_mut_data()?;
    basket
        .serialize(&mut &mut data[..BasketPolicy::LEN])
        .map_err(|_| ProgramError::AccountDataTooSmall)
}

#[allow(clippy::too_many_arguments)]
fn process_initialize_basket_vault(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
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
    drift_user: Pubkey,
    pyth_feed_id: [u8; 32],
    max_pyth_conf_bps: u16,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let basket_ai = next_account_info(acc_iter)?;
    let system_ai = next_account_info(acc_iter)?;

    if !authority_ai.is_signer {
        return Err(TailCollarError::Unauthorized.into());
    }
    if *system_ai.key != system_program::id() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if initial_collateral_e6 == 0 {
        return Err(TailCollarError::ZeroCollateral.into());
    }
    if oracle_authority == Pubkey::default() || pyth_feed_id == [0u8; 32] {
        return Err(TailCollarError::InvalidPolicyParams.into());
    }
    validate_basket_policy_params(
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_single_leg_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
    )?;
    validate_pyth_pin_config(&pyth_feed_id, max_pyth_conf_bps)?;

    let (expected_pda, bump) = BasketPolicy::derive_pda(program_id, authority_ai.key, basket_id);
    if *basket_ai.key != expected_pda {
        return Err(TailCollarError::InvalidPda.into());
    }
    if basket_ai.owner != &system_program::id() || !basket_ai.data_is_empty() {
        return Err(TailCollarError::VaultAlreadyInitialized.into());
    }

    let rent = Rent::get()?;
    let min_lamports = rent.minimum_balance(BasketPolicy::LEN);
    let basket_id_le = basket_id.to_le_bytes();
    let seeds: &[&[u8]] = &[BASKET_SEED, authority_ai.key.as_ref(), &basket_id_le, &[bump]];

    let existing_lamports = basket_ai.lamports();
    if existing_lamports == 0 {
        invoke_signed(
            &system_instruction::create_account(
                authority_ai.key,
                basket_ai.key,
                min_lamports,
                BasketPolicy::LEN as u64,
                program_id,
            ),
            &[authority_ai.clone(), basket_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
    } else {
        let shortfall = min_lamports.saturating_sub(existing_lamports);
        if shortfall > 0 {
            invoke_signed(
                &system_instruction::transfer(authority_ai.key, basket_ai.key, shortfall),
                &[authority_ai.clone(), basket_ai.clone(), system_ai.clone()],
                &[],
            )?;
        }
        invoke_signed(
            &system_instruction::allocate(basket_ai.key, BasketPolicy::LEN as u64),
            &[basket_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
        invoke_signed(
            &system_instruction::assign(basket_ai.key, program_id),
            &[basket_ai.clone(), system_ai.clone()],
            &[seeds],
        )?;
    }

    let basket = BasketPolicy {
        discriminator: BASKET_DISCRIMINATOR,
        authority: *authority_ai.key,
        keeper,
        oracle_authority,
        basket_id,
        collateral_usdc_e6: initial_collateral_e6,
        perp_notional_e6: 0,
        active_leg_count: 0,
        legs: [CatalystLeg::default(); MAX_BASKET_LEGS],
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_single_leg_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
        drift_market_index,
        drift_user,
        last_spot_e6: 0,
        last_rebalance_ts: 0,
        paused: false,
        rebalance_count: 0,
        settled_epochs: 0,
        pyth_feed_id,
        max_pyth_conf_bps,
        bump,
    };

    save_basket(basket_ai, &basket)?;
    msg!(
        "TailCollar v0.3: initialized basket_id={} coll={} max_leg_bps={} drift_mkt={}",
        basket_id,
        initial_collateral_e6,
        max_single_leg_bps,
        drift_market_index
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_execute_pyth_basket_rebalance(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    target_perp_notional_e6: i64,
    legs: &[CatalystLegInput],
    quoted_slippage_bps: u16,
    user_order_id: u8,
    dispatch_drift_cpi: bool,
) -> ProgramResult {
    if accounts.len() < 4 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let actor_ai = &accounts[0];
    let basket_ai = &accounts[1];
    let oracle_ai = &accounts[2];
    let pyth_ai = &accounts[3];

    let mut basket = load_verified_basket(program_id, basket_ai)?;
    if !actor_ai.is_signer
        || (*actor_ai.key != basket.authority && *actor_ai.key != basket.keeper)
    {
        return Err(TailCollarError::Unauthorized.into());
    }
    if !oracle_ai.is_signer || *oracle_ai.key != basket.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let pyth_quote = {
        let pyth_data = pyth_ai.try_borrow_data()?;
        parse_and_verify_pyth_data(
            pyth_ai.owner,
            &pyth_data,
            &basket.pyth_feed_id,
            basket.max_pyth_conf_bps,
        )?
    };

    let clock = Clock::get()?;
    let check = check_guarded_basket_rebalance_with_skew(
        &basket,
        target_perp_notional_e6,
        legs,
        pyth_quote.spot_price_e6,
        pyth_quote.publish_time,
        clock.unix_timestamp,
        quoted_slippage_bps,
        PYTH_MAX_FUTURE_SKEW_SEC,
    )?;

    // Build and verify canonical Drift Protocol v2 slippage-clamped Limit order params (encoded once)
    let drift_bundle = if target_perp_notional_e6 != 0 {
        let params = build_guarded_drift_order_params(
            target_perp_notional_e6,
            pyth_quote.spot_price_e6,
            quoted_slippage_bps,
            basket.drift_market_index,
            user_order_id,
            clock.unix_timestamp,
            basket.max_oracle_staleness_sec,
        )?;
        let ix_bytes = encode_place_perp_order_ix_data(&params)?;
        Some((params, ix_bytes))
    } else if dispatch_drift_cpi {
        return Err(TailCollarError::InvalidDriftCpi.into());
    } else {
        None
    };

    // Checks-Effects-Interactions: persist state BEFORE optional external Drift CPI
    basket.perp_notional_e6 = target_perp_notional_e6;
    basket.active_leg_count = legs.len() as u8;
    basket.legs = [CatalystLeg::default(); MAX_BASKET_LEGS];
    for (i, leg) in legs.iter().enumerate() {
        basket.legs[i] = CatalystLeg {
            shares_e6: leg.shares_e6,
            entry_prob_bps: leg.event_prob_bps,
            coverage_weight_bps: leg.coverage_weight_bps,
            reserved: 0,
        };
    }
    basket.last_spot_e6 = pyth_quote.spot_price_e6;
    basket.last_rebalance_ts = clock.unix_timestamp.max(pyth_quote.publish_time);
    basket.rebalance_count = basket.rebalance_count.saturating_add(1);
    save_basket(basket_ai, &basket)?;

    if let Some((p, ix_bytes)) = drift_bundle {
        if dispatch_drift_cpi {
            let basket_id_le = basket.basket_id.to_le_bytes();
            let seeds: &[&[u8]] = &[
                BASKET_SEED,
                basket.authority.as_ref(),
                &basket_id_le,
                &[basket.bump],
            ];
            dispatch_drift_place_perp_order_cpi(
                basket_ai,
                seeds,
                &basket.drift_user,
                &accounts[4..],
                ix_bytes,
            )?;
        }
        msg!(
            "TailCollar v0.3: Pyth basket #{} OK | legs={} conc_bps={} net_jvar_bps={} drift_base={} drift_px={} cpi={}",
            basket.rebalance_count,
            legs.len(),
            check.max_leg_concentration_bps,
            check.net_tail_loss_bps,
            p.base_asset_amount,
            p.price,
            dispatch_drift_cpi
        );
    } else {
        msg!(
            "TailCollar v0.3: Pyth basket #{} OK | legs={} conc_bps={} net_jvar_bps={}",
            basket.rebalance_count,
            legs.len(),
            check.max_leg_concentration_bps,
            check.net_tail_loss_bps
        );
    }
    Ok(())
}

fn process_settle_pyth_basket_epoch(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    outcomes_mask: u8,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let basket_ai = next_account_info(acc_iter)?;
    let oracle_ai = next_account_info(acc_iter)?;
    let pyth_ai = next_account_info(acc_iter)?;

    let mut basket = load_verified_basket(program_id, basket_ai)?;
    if !authority_ai.is_signer || *authority_ai.key != basket.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    if !oracle_ai.is_signer || *oracle_ai.key != basket.oracle_authority {
        return Err(TailCollarError::Unauthorized.into());
    }

    let pyth_quote = {
        let pyth_data = pyth_ai.try_borrow_data()?;
        parse_and_verify_pyth_data(
            pyth_ai.owner,
            &pyth_data,
            &basket.pyth_feed_id,
            basket.max_pyth_conf_bps,
        )?
    };

    let clock = Clock::get()?;
    verify_pyth_settlement_timestamp(
        pyth_quote.publish_time,
        basket.last_rebalance_ts,
        clock.unix_timestamp,
        basket.max_oracle_staleness_sec,
    )?;

    let new_collateral =
        settle_basket_epoch_collateral(&basket, pyth_quote.spot_price_e6, outcomes_mask)?;
    basket.collateral_usdc_e6 = new_collateral;
    basket.perp_notional_e6 = 0;
    basket.active_leg_count = 0;
    basket.legs = [CatalystLeg::default(); MAX_BASKET_LEGS];
    basket.last_spot_e6 = pyth_quote.spot_price_e6;
    // Advance watermark on settlement so Epoch N+1 cannot reopen using an older Pyth quote
    basket.last_rebalance_ts = clock.unix_timestamp.max(pyth_quote.publish_time);
    basket.settled_epochs = basket.settled_epochs.saturating_add(1);

    save_basket(basket_ai, &basket)?;
    msg!(
        "TailCollar v0.3: Pyth basket settled epoch #{} mask={} spot_e6={} new_coll={}",
        basket.settled_epochs,
        outcomes_mask,
        pyth_quote.spot_price_e6,
        new_collateral
    );
    Ok(())
}

fn process_set_basket_paused(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    paused: bool,
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let basket_ai = next_account_info(acc_iter)?;

    let mut basket = load_verified_basket(program_id, basket_ai)?;
    if !authority_ai.is_signer || *authority_ai.key != basket.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    basket.paused = paused;
    save_basket(basket_ai, &basket)?;
    msg!("TailCollar v0.3: basket_id={} paused={}", basket.basket_id, paused);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_update_basket_policy(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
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
) -> ProgramResult {
    let acc_iter = &mut accounts.iter();
    let authority_ai = next_account_info(acc_iter)?;
    let basket_ai = next_account_info(acc_iter)?;

    let mut basket = load_verified_basket(program_id, basket_ai)?;
    if !authority_ai.is_signer || *authority_ai.key != basket.authority {
        return Err(TailCollarError::Unauthorized.into());
    }
    if oracle_authority == Pubkey::default() || pyth_feed_id == [0u8; 32] {
        return Err(TailCollarError::InvalidPolicyParams.into());
    }
    validate_basket_policy_params(
        max_leverage_bps,
        max_jump_var_bps,
        max_hedge_budget_bps,
        max_single_leg_bps,
        max_oracle_staleness_sec,
        max_slippage_bps,
        jump_shock_bps,
    )?;
    validate_pyth_pin_config(&pyth_feed_id, max_pyth_conf_bps)?;

    let policy_changed = oracle_authority != basket.oracle_authority
        || max_leverage_bps != basket.max_leverage_bps
        || max_jump_var_bps != basket.max_jump_var_bps
        || max_hedge_budget_bps != basket.max_hedge_budget_bps
        || max_single_leg_bps != basket.max_single_leg_bps
        || max_oracle_staleness_sec != basket.max_oracle_staleness_sec
        || max_slippage_bps != basket.max_slippage_bps
        || jump_shock_bps != basket.jump_shock_bps
        || drift_market_index != basket.drift_market_index
        || drift_user != basket.drift_user
        || pyth_feed_id != basket.pyth_feed_id
        || max_pyth_conf_bps != basket.max_pyth_conf_bps;

    // Allow rotating `keeper` anytime, but forbid changing risk/oracle/Pyth/Drift config mid-position
    if policy_changed && basket.has_open_position() {
        return Err(TailCollarError::EpochNotSettled.into());
    }

    basket.keeper = keeper;
    basket.oracle_authority = oracle_authority;
    basket.max_leverage_bps = max_leverage_bps;
    basket.max_jump_var_bps = max_jump_var_bps;
    basket.max_hedge_budget_bps = max_hedge_budget_bps;
    basket.max_single_leg_bps = max_single_leg_bps;
    basket.max_oracle_staleness_sec = max_oracle_staleness_sec;
    basket.max_slippage_bps = max_slippage_bps;
    basket.jump_shock_bps = jump_shock_bps;
    basket.drift_market_index = drift_market_index;
    basket.drift_user = drift_user;
    basket.pyth_feed_id = pyth_feed_id;
    basket.max_pyth_conf_bps = max_pyth_conf_bps;

    save_basket(basket_ai, &basket)?;
    msg!("TailCollar v0.3: basket policy updated basket_id={}", basket.basket_id);
    Ok(())
}
