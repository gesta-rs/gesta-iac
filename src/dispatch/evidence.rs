use super::{Error, Recovery, RecoveryRequest};
use crate::identity::{DispatchId, InstanceId};

/// Private correlation fields. The engine captures these before the call and compares
/// them to the authenticated dispatch before accepting any result.
#[derive(PartialEq, Eq)]
pub struct Correlation<'a> {
    pub dispatch: DispatchId,
    pub intent: &'a str,
    pub action: &'a str,
    pub instance: InstanceId,
    pub scope: &'a [u8],
    pub lookup: &'a [u8],
}

impl<'a, P, A> RecoveryRequest<'a, P, A> {
    pub(crate) fn correlation(&self) -> Correlation<'a> {
        Correlation {
            dispatch: self.dispatch,
            intent: self.intent,
            action: self.action,
            instance: self.instance,
            scope: self.scope,
            lookup: self.lookup,
        }
    }
}

/// Classification only. The live writer and attempt are checked separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    Wait,
    Record,
    RecordDeleted,
    Retry,
    Fail,
}

impl Correlation<'_> {
    /// A matching negative proof is necessary, but not sufficient, for a retry.
    /// The store must also consume it under the grant and current attempt number.
    pub fn check<A>(
        &self,
        evidence: &Correlation<'_>,
        proof: &Recovery<A>,
    ) -> Result<Verdict, Error> {
        if self != evidence {
            return Err(Error::EvidenceMismatch);
        }
        let deletion = match self.action {
            "delete" | "cleanup" | "replace_delete_first" => true,
            "create" | "update" | "create_replacement" | "replace_create_first" => false,
            _ => return Err(Error::InvalidRecovery),
        };
        match proof {
            Recovery::Applied(_) if deletion => Err(Error::InvalidRecovery),
            Recovery::Deleted if !deletion => Err(Error::InvalidRecovery),
            Recovery::Applied(_) => Ok(Verdict::Record),
            Recovery::Deleted => Ok(Verdict::RecordDeleted),
            Recovery::RefusedFinal => Ok(Verdict::Fail),
            Recovery::NotAppliedFinal => Ok(Verdict::Retry),
            Recovery::Inconclusive => Ok(Verdict::Wait),
        }
    }
}
