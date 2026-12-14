//! Custom error codes for the TailCollar Solana Guarded Event-Collar Program.

use solana_program::program_error::ProgramError;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailCollarError {
    InvalidInstruction = 6000,
    Unauthorized = 6001,
    VaultPaused = 6002,
    InvalidPda = 6003,
    VaultAlreadyInitialized = 6004,
    VaultNotInitialized = 6005,
    InvalidPolicyParams = 6006,
    InvalidOraclePrice = 6007,
    InvalidEventProbability = 6008,
    StaleOracleTimestamp = 6009,
    FutureOracleTimestamp = 6010,
    SlippageLimitExceeded = 6011,
    LeverageLimitExceeded = 6012,
    HedgeBudgetExceeded = 6013,
    JumpVarLimitExceeded = 6014,
    MathOverflow = 6015,
    ZeroCollateral = 6016,
    EpochNotSettled = 6017,
    NoActivePosition = 6018,
    InvalidPythOracle = 6019,
    OracleFeedMismatch = 6020,
    OracleConfidenceTooWide = 6021,
}

impl From<TailCollarError> for ProgramError {
    fn from(e: TailCollarError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
