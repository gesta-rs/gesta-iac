use crate::{
    Cx, Provider, ProviderError, Resource,
    identity::{DispatchId, InstanceId, OperationId, ResourceId, StageId},
};

/// Provider-specific proof about the original call, never a request to repeat it.
#[non_exhaustive]
pub enum Recovery<A> {
    Applied(A),
    Deleted,
    /// No effect, and the original request can no longer commit.
    NotAppliedFinal,
    /// Definitive refusal without an effect.
    RefusedFinal,
    Inconclusive,
}

/// Borrowed, authenticated inputs. Correlate evidence with this dispatch and copy,
/// not with the resource's current display name. Scope and lookup are opaque bytes.
#[non_exhaustive]
pub struct RecoveryRequest<'a, P, A> {
    pub stage: StageId,
    pub operation: OperationId,
    pub resource: ResourceId,
    pub dispatch: DispatchId,
    /// One-based attempt within this dispatch. A finality proof must cover this attempt.
    pub attempt: u64,
    pub intent: &'a str,
    pub action: &'a str,
    pub instance: InstanceId,
    pub scope: &'a [u8],
    pub lookup: &'a [u8],
    pub props: &'a P,
    pub prior: Option<&'a A>,
}

/// Opt in to operations on a previously observed copy. All calls must honor the
/// pinned lookup. Never adopt a copy or derive a different name from the context.
/// Replacement creation uses [`CreateProvider`] on the same client and scope.
pub trait ExistingProvider<R: Resource>: CreateProvider<R> {
    /// Return fresh ownership and physical id. Absence is not proof of deletion.
    fn observe_copy(
        &self,
        cx: &Cx,
        request: &RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<(crate::Owner, String), ProviderError>>;
    /// Update the named copy only. Never create or replace it if it disappeared.
    fn update_copy(
        &self,
        cx: &Cx,
        request: &RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<R::Attrs, ProviderError>>;
    /// Delete only the confirmed copy. Cleanup targets the old instance.
    fn delete_copy(
        &self,
        cx: &Cx,
        request: &RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<(), ProviderError>>;
}

/// Durable result of an existing-copy operation. An unknown effect keeps the
/// reservation. A final negative proof does not itself retry the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExistingResult {
    Observed,
    Deleted,
    /// The prior copy is gone. Only the distinct, approved creation may follow.
    DeletedPrior,
    Unknown,
    Failed,
    NotAppliedFinal,
}

/// Opt in to journaled creates only when the provider can honor the pinned lookup.
/// A legacy `reconcile` that derives a new name is not a safe substitute.
pub trait CreateProvider<R: Resource>: Provider<R> {
    /// Normalized, credential-free destination of this provider client.
    fn scope(&self) -> &[u8];
    /// Read the pinned destination without changing it. Return true only if absent.
    fn absent(
        &self,
        cx: &Cx,
        request: &RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<bool, ProviderError>>;
    /// Create only at this lookup, without adopting an existing resource. A lost
    /// reply or other error requires [`Provider::recover`], not a blind retry.
    fn create(
        &self,
        cx: &Cx,
        request: &RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<R::Attrs, ProviderError>>;
}

/// An explicit retry of the given attempt, not of whichever attempt is current
/// when the request arrives. A repeated request cannot consume a later proof.
pub struct Retry<'a> {
    pub attempt: u64,
    pub dirty_generation: u64,
    pub proposed: &'a crate::record::Map,
}

/// A terminal result is reported only after the journal CAS. Neither unresolved
/// status grants permission to dispatch again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreateResult {
    Observed,
    Failed,
    Unknown,
    NotAppliedFinal,
}
