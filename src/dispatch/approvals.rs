use super::{Error, FrozenPlan, Record, RecordKey, Slot, StageBinding, field, index};
use crate::identity::{DispatchId, OperationId, ResourceId};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

/// Sealed dispatch inputs and the public plan committing to their exact bytes.
/// Reuse this batch after a lost upload. Sealing it again produces different versions.
pub struct Approvals {
    plan: FrozenPlan,
    frames: BTreeMap<DispatchId, Vec<u8>>,
    order: Vec<DispatchId>,
}

impl Approvals {
    // The v9 plan exposes only the first edge. For fan-in, bind the rest to
    // the dispatch id so a keyless stage can verify a secondary blocker.
    pub(crate) fn dependent_id(
        operation: OperationId,
        resource: ResourceId,
        instance: crate::identity::InstanceId,
        action: &str,
        dependencies: &[DispatchId],
    ) -> Result<DispatchId, Error> {
        let bytes = serde_json::to_vec(&(
            "gesta-prerequisites-v1",
            operation,
            resource,
            instance,
            action,
            dependencies,
        ))
        .map_err(|_| Error::InvalidIndex)?;
        index::finish(super::Sha256::default(), &bytes)
            .get(..32)
            .ok_or(Error::InvalidIndex)?
            .parse()
            .map_err(|_| Error::InvalidIndex)
    }
    /// Records arrive in call order. Every prerequisite must already be in the batch,
    /// including the approved prior deletion of a delete-first replacement. Only the
    /// dispatch index sorts by id. Nothing is uploaded or reserved by this method.
    pub fn seal(
        binding: &StageBinding,
        key: &RecordKey<'_>,
        operation: OperationId,
        records: impl IntoIterator<Item = Record>,
    ) -> Result<Self, Error> {
        if !key.bound_to(binding.stack(), binding.stage()) {
            return Err(Error::WrongStage);
        }
        let mut frames = BTreeMap::new();
        let mut entries = BTreeMap::new();
        let mut order = Vec::new();
        for record in records {
            let map = record.payload()?;
            if field(map, "operation")?.text()?.parse() != Ok(operation)
                || field(map, "stage")?.text()?.parse() != Ok(binding.stage())
            {
                return Err(Error::WrongStage);
            }
            let resource: ResourceId =
                field(map, "resource")?.text()?.parse().map_err(|_| Error::InvalidIndex)?;
            let id: DispatchId =
                field(map, "dispatch")?.text()?.parse().map_err(|_| Error::InvalidIndex)?;
            if frames.contains_key(&id) {
                return Err(Error::InvalidIndex);
            }
            let mut requires = None;
            for value in field(map, "dependencies")?.array()? {
                let prior: DispatchId = value.text()?.parse().map_err(|_| Error::InvalidIndex)?;
                if !frames.contains_key(&prior) {
                    return Err(Error::InvalidIndex);
                }
                requires.get_or_insert(prior);
            }
            let bytes = key.seal(&record, &Slot::new("approved_intent", resource, None)?)?;
            let hash = index::finish(super::Sha256::default(), &bytes);
            entries.insert(id,json!({"resource":resource,"action":field(map,"action")?.text()?,"instance":field(map,"instance")?.text()?,"requires":requires,"intent":{"length":bytes.len(),"version":hash}}));
            order.push(id);
            frames.insert(id, bytes);
        }
        let mut pages = BTreeMap::new();
        let plan = match index::ordered_pages(entries, Some(&mut pages))? {
            None => FrozenPlan::empty(binding.stage(), operation),
            Some(root) => FrozenPlan::restore(binding.stage(), operation, &root, &Arc::new(pages))
                .map_err(|_| Error::InvalidIndex)?,
        };
        Ok(Self { plan, frames, order })
    }

    pub(crate) fn check_dependencies(
        plan: &FrozenPlan,
        id: DispatchId,
        dependencies: &[DispatchId],
    ) -> Result<(), Error> {
        let step = plan.dispatch(id).ok_or(Error::MissingObject)?;
        if dependencies.first().copied() != step.requires
            || dependencies.len() > 256
            || !dependencies.is_sorted_by(|a, b| a < b)
            || dependencies.iter().any(|&dep| dep == id || plan.dispatch(dep).is_none())
            || dependencies.len() > 1
                && Self::dependent_id(
                    plan.operation(),
                    step.resource,
                    step.instance,
                    step.action(),
                    dependencies,
                )? != id
        {
            return Err(Error::IntentMismatch);
        }
        Ok(())
    }

    pub fn plan(&self) -> &FrozenPlan {
        &self.plan
    }
    pub fn order(&self) -> &[DispatchId] {
        &self.order
    }
    pub fn intent(&self, id: DispatchId) -> Option<&[u8]> {
        self.frames.get(&id).map(Vec::as_slice)
    }

    /// Supply plan pages in admission order, after staging the sealed approvals.
    pub fn pages(&self) -> Result<Vec<(&str, &[u8])>, Error> {
        let mut ordered = Vec::with_capacity(self.plan.pages.len());
        if let Some(root) = self.plan.root() {
            self.visit(root, &mut ordered)?;
        }
        Ok(ordered)
    }

    fn visit<'a>(&'a self, id: &str, ordered: &mut Vec<(&'a str, &'a [u8])>) -> Result<(), Error> {
        let (hash, bytes) = self.plan.pages.get_key_value(id).ok_or(Error::MissingObject)?;
        #[derive(serde::Deserialize)]
        struct Edge<'a> {
            page: &'a str,
        }
        #[derive(serde::Deserialize)]
        struct Page<'a> {
            #[serde(default, borrow)]
            children: Vec<Edge<'a>>,
        }
        let page: Page<'_> = serde_json::from_str(bytes).map_err(|_| Error::InvalidIndex)?;
        for child in page.children {
            self.visit(child.page, ordered)?;
        }
        ordered.push((hash, bytes.as_bytes()));
        Ok(())
    }
}
