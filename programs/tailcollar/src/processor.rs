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
