use super::{Error, Plan, Step};
use crate::{
    Action, DeclarationMatch, Reference,
    identity::{ResourceId, ResourcePath},
    input::{pick, references, resolve, resolve_known},
    outputs::is_external,
    reservation::BoundPlan,
};
use serde_json::Value as Json;
use std::collections::BTreeMap;

impl Plan<'_> {
    fn step(&self, path: &ResourcePath) -> Option<&Step> {
        self.steps.get(*self.declared.get(path)?)
    }

    fn recorded(&self, id: Option<ResourceId>, reference: &Reference) -> Option<&Json> {
        let attrs = self.previous.get(&id?)?.row.attrs.as_ref()?;
        pick(attrs, &reference.path)
    }

    fn known(&self, path: &ResourcePath, reference: &Reference) -> bool {
        match self.step(path).map(|step| step.action) {
            Some(Action::Noop) => true,
            Some(Action::Update) => self
                .stack
                .declared(path)
                .and_then(|d| self.providers.get(d.resource_type))
                .zip(reference.path.first())
                .is_some_and(|(provider, key)| provider.stable_attrs().contains(&key.as_str())),
            _ => false,
        }
    }

    pub(super) fn preview(
        &self,
        value: &Json,
        declarations: &BTreeMap<&ResourcePath, &DeclarationMatch<'_>>,
    ) -> Result<(Json, Vec<Reference>), Error> {
        let (props, unknown) = resolve_known(value, &|reference| {
            if is_external(reference) {
                return self.external.get(reference).cloned();
            }
            let target = declarations.get(reference.target.as_deref()?)?;
            if reference.recorded {
                return Some(
                    self.recorded(target.existing, reference).cloned().unwrap_or(Json::Null),
                );
            }
            if !self.known(target.path, reference) {
                return None;
            }
            self.recorded(target.existing, reference).cloned()
        });
        for reference in &unknown {
            if is_external(reference)
                || reference.recorded
                || reference.target.as_deref().is_none_or(|path| {
                    !declarations.contains_key(path) || self.known(path, reference)
                })
            {
                return Err(Error::Invalid(format!("cannot resolve {reference}")));
            }
        }
        Ok((props, unknown))
    }

    fn bound(&self, bound: &BoundPlan<'_>, path: &ResourcePath) -> Result<ResourceId, Error> {
        let item = bound.get(path).ok_or(Error::Stale)?;
        let declared = self.stack.declared(path).ok_or(Error::Stale)?;
        let step = self.step(path).ok_or(Error::Stale)?;
        if !std::ptr::eq(declared, item.declaration.resource)
            || item.declaration.existing != step.existing
            || step.existing.is_some_and(|id| id != item.resource)
        {
            return Err(Error::Stale);
        }
        Ok(item.resource)
    }

    fn resolve_value(
        &self,
        bound: &BoundPlan<'_>,
        value: &Json,
        current: &BTreeMap<ResourceId, Json>,
    ) -> Result<Json, Error> {
        let resolved = resolve(value, &|reference| {
            if is_external(reference) {
                return self.external.get(reference).cloned();
            }
            let path = reference.target.as_deref()?;
            let id = self.bound(bound, path).ok()?;
            let existing = self.step(path)?.existing;
            if reference.recorded {
                return Some(self.recorded(existing, reference).cloned().unwrap_or(Json::Null));
            }
            let actual = pick(current.get(&id)?, &reference.path)?;
            // A provider's stable-attribute promise was part of the preview. Do not silently
            // substitute a different value even if it would yield the same action.
            if self.known(path, reference) && self.recorded(existing, reference) != Some(actual) {
                return None;
            }
            Some(actual.clone())
        })
        .map_err(|reference| Error::Invalid(format!("cannot resolve pinned input {reference}")))?;
        if !references(&resolved).is_empty() {
            return Err(Error::Invalid("a resolved value contains a symbolic input".into()));
        }
        Ok(resolved)
    }

    /// Resolve inputs using only the bound operation's ordinary upstream results. Recorded
    /// values always come from the predecessor, including when the target has already run.
    pub fn props(
        &self,
        bound: &BoundPlan<'_>,
        path: &ResourcePath,
        current: &BTreeMap<ResourceId, Json>,
    ) -> Result<Json, Error> {
        self.bound(bound, path)?;
        let target = self.stack.declared(path).ok_or(Error::Stale)?;
        self.resolve_value(bound, &target.props, current)
    }

    /// Re-diff before constructing a dispatch. This checks the preview ceiling, not the
    /// sealed intent, owner evidence or writer grant required for a provider call.
    pub fn resolve(
        &self,
        bound: &BoundPlan<'_>,
        path: &ResourcePath,
        current: &BTreeMap<ResourceId, Json>,
    ) -> Result<(Action, Json), Error> {
        let step = self.step(path).ok_or(Error::Stale)?;
        let props = self.props(bound, path, current)?;
        let (action, details) = self.evaluate(path, step.existing, &props, true)?;
        if action != step.action
            && !matches!(
                (step.action, action),
                (Action::Replace { .. }, Action::Update | Action::Noop)
                    | (Action::Update, Action::Noop)
            )
        {
            return Err(Error::Ceiling(path.clone()));
        }
        for detail in details.iter().filter(|d| d.destroys) {
            if !step.details.iter().any(|old| old.destroys && old.text == detail.text) {
                return Err(Error::Ceiling(path.clone()));
            }
        }
        Ok((action, props))
    }

    /// Resolve the deployment's outputs from the same operation as its provider inputs.
    pub fn outputs(
        &self,
        bound: &BoundPlan<'_>,
        current: &BTreeMap<ResourceId, Json>,
    ) -> Result<BTreeMap<String, Json>, Error> {
        self.stack
            .outputs()
            .iter()
            .map(|(name, value)| Ok((name.clone(), self.resolve_value(bound, value, current)?)))
            .collect()
    }
}
