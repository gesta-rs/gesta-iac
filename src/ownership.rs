//! Ownership transaction rules shared by stage and registry stores. These types do not
//! authorize I/O. Run them under the current writer fence, inside the store transaction.
//! An inactive claim never serves as evidence of an observed physical resource.
mod claim;
mod owner;
mod publication;
pub use claim::*;
pub use owner::*;
pub use publication::*;

/// Stable refusal codes. Do not include private observation or provider data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("duplicate_instance")]
    DuplicateInstance,
    #[error("stale_owner")]
    StaleOwner,
    #[error("wrong_stage")]
    WrongStage,
    #[error("wrong_instance")]
    WrongInstance,
    #[error("namespace_conflict")]
    NamespaceConflict,
    #[error("reserved")]
    Reserved,
    #[error("retired")]
    Retired,
    #[error("outcome_unknown")]
    OutcomeUnknown,
    #[error("invalid_owner")]
    InvalidOwner,
    #[error("decision_mismatch")]
    DecisionMismatch,
    #[error("invalid_transition")]
    InvalidTransition,
    #[error("wrong_operation")]
    WrongOperation,
    #[error("non_provider")]
    NonProvider,
    #[error("id_collision")]
    IdCollision,
    #[error("stale_binding")]
    StaleBinding,
    #[error("stale_membership")]
    StaleMembership,
    #[error("recovery_only")]
    RecoveryOnly,
    #[error("ack_mismatch")]
    AckMismatch,
    #[error("incomplete")]
    Incomplete,
    #[error("wrong_leaf")]
    WrongLeaf,
    #[error("wrong_page")]
    WrongPage,
    #[error("batch_conflict")]
    BatchConflict,
    #[error("stale_batch")]
    StaleBatch,
    #[error("superseded_operation")]
    SupersededOperation,
    #[error("too_large")]
    TooLarge,
    #[error(transparent)]
    Grant(#[from] crate::registry::Error),
}
