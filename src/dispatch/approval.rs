use super::Error;
use crate::record::{Map, Record, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionMode {
    Approved,
    Reduced,
    Satisfied,
}

impl super::Existing<'_> {
    /// Derive a smaller call from the frozen create-first replacement. This does
    /// not release the reserved instance or authorize a provider call.
    pub fn reduction(&self, mode: ResolutionMode) -> Result<Map, Error> {
        let approval = self.plan.open_intent(self.binding, self.key, self.dispatch, self.intent)?;
        reduction(&approval, mode)
    }
}

pub(crate) fn reduction(approval: &Record, mode: ResolutionMode) -> Result<Map, Error> {
    let basis = approval.payload()?;
    if super::field(basis, "action")?.text()? != "replace_create_first" {
        return Err(Error::PlanCeiling);
    }
    let mut proposed = basis.clone();
    let action = match mode {
        ResolutionMode::Approved => return Err(Error::PlanCeiling),
        ResolutionMode::Satisfied => {
            proposed.insert("proposal".into(), Value::Null);
            "noop"
        }
        ResolutionMode::Reduced => {
            let prior = super::field(basis, "prior")?.map()?;
            let Some(Value::Map(copy)) = proposed.get_mut("proposal") else {
                return Err(Error::IntentMismatch);
            };
            for key in ["instance", "lookup"] {
                copy.insert(key.into(), super::field(prior, key)?.clone());
            }
            "update"
        }
    };
    proposed.insert("action".into(), Value::Text(action.into()));
    proposed.insert("instance".into(), super::field(basis, "prior_instance")?.clone());
    proposed.insert("order".into(), Value::Null);
    proposed.insert("destroys".into(), Value::Array(Vec::new()));
    Ok(proposed)
}

/// Check a provider re-diff against the opened `approved_intent` from the frozen plan.
/// The caller must authenticate the slot and plan membership before using this decision.
pub fn check_intent(approved: &Record, proposed: &Map) -> Result<ResolutionMode, Error> {
    let basis = approved.payload()?;
    // Only approved intents have a maximum, validated to equal their original action.
    let maximum = basis.get("maximum").ok_or(Error::IntentMismatch)?.text()?;
    let action = proposed.get("action").ok_or(Error::PlanCeiling)?.text()?;
    let mode = match (maximum, action) {
        (old, new) if old == new => ResolutionMode::Approved,
        ("replace_create_first" | "replace_delete_first", "update") => ResolutionMode::Reduced,
        ("update" | "replace_create_first" | "replace_delete_first", "noop") => {
            ResolutionMode::Satisfied
        }
        ("replace_create_first", "replace_delete_first")
        | ("replace_delete_first", "replace_create_first") => return Err(Error::ReplacementOrder),
        _ => return Err(Error::PlanCeiling),
    };

    // Compare the entire closed map. Even a reduction keeps every field except the
    // effective call, its target and the destructive work it no longer requires.
    if basis.len() != proposed.len() {
        return Err(Error::IntentMismatch);
    }
    for ((key, original), (name, candidate)) in basis.iter().zip(proposed) {
        if key != name {
            return Err(Error::IntentMismatch);
        }
        let expected = match key.as_str() {
            "action" => continue,
            "instance" if mode != ResolutionMode::Approved => {
                basis.get("prior_instance").ok_or(Error::IntentMismatch)?
            }
            "order" if mode != ResolutionMode::Approved => &Value::Null,
            "destroys" if mode != ResolutionMode::Approved => {
                if !matches!(candidate, Value::Array(items) if items.is_empty()) {
                    return Err(Error::DestructiveDetail);
                }
                continue;
            }
            "proposal" if mode == ResolutionMode::Satisfied => &Value::Null,
            "proposal" if mode == ResolutionMode::Reduced => {
                let prior = basis.get("prior").ok_or(Error::IntentMismatch)?.map()?;
                check_update(prior, original.map()?, candidate)?;
                continue;
            }
            _ => original,
        };
        if candidate != expected {
            return Err(match key.as_str() {
                "maximum" => Error::PlanCeiling,
                "order" => Error::ReplacementOrder,
                "destroys" => Error::DestructiveDetail,
                "scope" => Error::ScopeChanged,
                "proposal" | "instance" => Error::ProposalChanged,
                "preflight" => Error::ForeignOwner,
                "owner_generation" => Error::StaleOwner,
                _ => Error::IntentMismatch,
            });
        }
    }
    Ok(mode)
}

pub(super) fn check_update(prior: &Map, approved: &Map, candidate: &Value) -> Result<(), Error> {
    let Value::Map(update) = candidate else {
        return Err(Error::ProposalChanged);
    };
    if update.len() != approved.len() {
        return Err(Error::ProposalChanged);
    }
    for (key, value) in approved {
        let expected = match key.as_str() {
            "instance" | "lookup" => prior.get(key).ok_or(Error::IntentMismatch)?,
            _ => value,
        };
        if update.get(key) != Some(expected) {
            return Err(Error::ProposalChanged);
        }
    }
    Ok(())
}
