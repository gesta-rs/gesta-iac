use super::capacity::Ledger;
use super::stage::Pending;
use super::writer::Writer;
use super::{CreateProject, Error, Initialize, Metadata, Page, Project, Register};
use crate::identity::StageId;
use crate::identity::{
    self, OperationId, ProjectId, StackAddress, StackId, StageAddress, StageBinding, StoreId,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Receipt {
    Initialize { request: Initialize, response: Metadata },
    CreateProject { request: CreateProject, response: Project },
    Register { request: Register, response: StageBinding },
}

/// The ordered receipts are the source of truth. Rebuild indexes with the same checks used
/// by writers. Never accept a snapshot containing a rejected request or an invented reply.
#[derive(Default)]
pub(super) struct State {
    receipts: Vec<Receipt>,
    requests: BTreeMap<OperationId, usize>,
    metadata: Option<Metadata>,
    ids: BTreeSet<String>,
    projects: BTreeMap<String, Project>,
    names: BTreeMap<ProjectId, String>,
    stacks: BTreeMap<StackAddress, StackId>,
    bindings: BTreeMap<StageAddress, StageBinding>,
    pub(super) stages: BTreeMap<StageId, u64>,
    pub(super) writers: BTreeMap<StageId, Writer>,
    pub(super) pending: BTreeMap<StageId, Pending>,
    pub(super) ledger: Option<Ledger>,
    pub(super) writer_changed: bool,
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // A local transaction holds separate registry and stage partitions. No
        // declaration key is part of a registration receipt or a writer grant.
        (&self.receipts, &self.writers, &self.pending, &self.ledger).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (receipts, writers, pending, ledger) = <(
            Vec<Receipt>,
            BTreeMap<StageId, Writer>,
            BTreeMap<StageId, Pending>,
            Option<Ledger>,
        )>::deserialize(d)?;
        let mut state = Self::default();
        if receipts.is_empty() {
            return Err(D::Error::custom(Error::Recovery));
        }
        for (i, receipt) in receipts.into_iter().enumerate() {
            let matches = match receipt {
                Receipt::Initialize { request, response } => {
                    state.initialize(request).as_ref() == Ok(&response)
                }
                Receipt::CreateProject { request, response } => {
                    state.create_project(request).as_ref() == Ok(&response)
                }
                Receipt::Register { request, response } => {
                    state.register(request).as_ref() == Ok(&response)
                }
            };
            if !matches || state.receipts.len() != i + 1 {
                return Err(D::Error::custom(Error::Recovery));
            }
        }
        let store = state.discover(None).map_err(D::Error::custom)?.store;
        for (stage, writer) in &writers {
            let binding =
                state.stages.get(stage).ok_or_else(|| D::Error::custom(Error::Recovery))?;
            writer
                .validate(store, *stage, *binding, state.generation())
                .map_err(D::Error::custom)?;
            if let Some(operation) = writer.operation()
                && pending
                    .get(stage)
                    .map(Pending::operation)
                    .or_else(|| ledger.as_ref()?.operation(*stage))
                    != Some(operation)
            {
                return Err(D::Error::custom(Error::Recovery));
            }
        }
        for (stage, rows) in &pending {
            if rows.stage() != *stage || !writers.contains_key(stage) {
                return Err(D::Error::custom(Error::Recovery));
            }
        }
        state.pending = pending;
        state.writers = writers;
        // Local loading attaches the immutable files before validating the ledger.
        state.ledger = ledger;
        Ok(state)
    }
}

impl State {
    pub(super) fn generation(&self) -> u64 {
        self.metadata.as_ref().map_or(0, |m| m.membership_generation)
    }

    pub(super) fn discover(&self, expected: Option<StoreId>) -> Result<&Metadata, Error> {
        let meta = self.metadata.as_ref().ok_or(Error::Uninitialized)?;
        if expected.is_some_and(|id| id != meta.store) {
            return Err(Error::PinMismatch);
        }
        Ok(meta)
    }

    fn receipt(&self, request: OperationId) -> Option<&Receipt> {
        self.receipts.get(*self.requests.get(&request)?)
    }

    fn record(&mut self, id: OperationId, receipt: Receipt) {
        self.requests.insert(id, self.receipts.len());
        self.receipts.push(receipt);
    }

    fn next(&self, expected: u64) -> Result<u64, Error> {
        if expected != self.generation() {
            return Err(Error::StaleMembership);
        }
        if expected >= crate::record::MAX_COUNTER {
            return Err(Error::CounterExhausted);
        }
        Ok(expected + 1)
    }

    fn add_project(&mut self, project: Project) {
        self.ids.insert(project.project.to_string());
        self.names.insert(project.project, project.name.clone());
        self.projects.insert(project.name.clone(), project);
    }

    pub(super) fn initialize(&mut self, req: Initialize) -> Result<Metadata, Error> {
        match self.receipt(req.request) {
            Some(Receipt::Initialize { request, response }) if request == &req => {
                return Ok(response.clone());
            }
            Some(_) => return Err(Error::RequestConflict),
            None if self.metadata.is_some() => return Err(Error::AlreadyReady),
            None => {}
        }
        let store = req.store.to_string();
        if store == req.default_project.to_string() {
            return Err(Error::IdCollision);
        }
        let response = Metadata {
            default_project: req.default_project,
            membership_generation: 1,
            store: req.store,
        };
        self.ids.insert(store);
        self.metadata = Some(response.clone());
        self.add_project(Project {
            membership_generation: 1,
            name: StageAddress::DEFAULT_PROJECT.into(),
            project: req.default_project,
        });
        self.record(req.request, Receipt::Initialize { request: req, response: response.clone() });
        Ok(response)
    }

    pub(super) fn create_project(&mut self, req: CreateProject) -> Result<Project, Error> {
        self.discover(Some(req.store))?;
        match self.receipt(req.request) {
            Some(Receipt::CreateProject { request, response }) if request == &req => {
                return Ok(response.clone());
            }
            Some(_) => return Err(Error::RequestConflict),
            None => {}
        }
        let generation = self.next(req.expected_membership_generation)?;
        identity::name(&req.name).map_err(|_| Error::InvalidName)?;
        if let Some(existing) = self.projects.get(&req.name) {
            return if existing.project == req.project {
                Ok(existing.clone())
            } else {
                Err(Error::AlreadyRegistered)
            };
        }
        if self.ids.contains(&req.project.to_string()) {
            return Err(Error::IdCollision);
        }
        let response = Project {
            membership_generation: generation,
            name: req.name.clone(),
            project: req.project,
        };
        self.metadata.as_mut().ok_or(Error::Uninitialized)?.membership_generation = generation;
        self.add_project(response.clone());
        self.record(
            req.request,
            Receipt::CreateProject { request: req, response: response.clone() },
        );
        Ok(response)
    }

    pub(super) fn project(&self, store: StoreId, name: &str) -> Result<Option<Project>, Error> {
        self.discover(Some(store))?;
        identity::name(name).map_err(|_| Error::InvalidName)?;
        Ok(self.projects.get(name).cloned())
    }

    pub(super) fn register(&mut self, req: Register) -> Result<StageBinding, Error> {
        self.discover(Some(req.store))?;
        match self.receipt(req.request) {
            Some(Receipt::Register { request, response }) if request == &req => {
                return Ok(response.clone());
            }
            Some(_) => return Err(Error::RequestConflict),
            None => {}
        }
        let generation = self.next(req.expected_membership_generation)?;
        let project = self.names.get(&req.project).ok_or(Error::MissingProject)?;
        let address = StackAddress::new(project, &req.stack_name)
            .and_then(|stack| StageAddress::new(stack, &req.stage_name))
            .map_err(|_| Error::InvalidName)?;
        let stack_id = req.stack.to_string();
        match self.stacks.get(address.stack()) {
            Some(id) if *id != req.stack => return Err(Error::StaleParent),
            None if self.ids.contains(&stack_id) => return Err(Error::IdCollision),
            _ => {}
        }
        if let Some(existing) = self.bindings.get(&address) {
            return if existing.stage() == req.stage {
                Ok(existing.clone())
            } else {
                Err(Error::AlreadyRegistered)
            };
        }
        let stage_id = req.stage.to_string();
        if stack_id == stage_id || self.ids.contains(&stage_id) {
            return Err(Error::IdCollision);
        }
        let response = StageBinding::new(
            req.store,
            req.project,
            req.stack,
            req.stage,
            address,
            format!("stage:{stage_id}"),
            1,
            generation,
        )
        .map_err(|_| Error::IdCollision)?;
        self.metadata.as_mut().ok_or(Error::Uninitialized)?.membership_generation = generation;
        self.ids.insert(stack_id);
        self.ids.insert(stage_id);
        self.stacks.insert(response.address().stack().clone(), req.stack);
        self.stages.insert(req.stage, response.generation());
        self.bindings.insert(response.address().clone(), response.clone());
        self.record(req.request, Receipt::Register { request: req, response: response.clone() });
        Ok(response)
    }

    pub(super) fn lookup(
        &self,
        store: StoreId,
        address: &StageAddress,
    ) -> Result<super::Lookup, Error> {
        Ok(super::Lookup {
            metadata: self.discover(Some(store))?.clone(),
            project: self.projects.get(address.project()).map(|p| p.project),
            stack: self.stacks.get(address.stack()).copied(),
            binding: self.bindings.get(address).cloned(),
        })
    }

    pub(super) fn resolve(
        &self,
        store: StoreId,
        address: &StageAddress,
    ) -> Result<Option<StageBinding>, Error> {
        self.discover(Some(store))?;
        Ok(self.bindings.get(address).cloned())
    }

    pub(super) fn list(
        &self,
        store: StoreId,
        project: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page, Error> {
        let generation = self.discover(Some(store))?.membership_generation;
        if !(1..=256).contains(&limit) {
            return Err(Error::InvalidLimit);
        }
        if let Some(name) = project {
            identity::name(name).map_err(|_| Error::InvalidName)?;
        }
        let filter = project.map_or_else(|| "all".into(), |p| format!("project:{p}"));
        let after = match cursor {
            Some(token) => {
                let cursor = Cursor::decode(token)?;
                if cursor.membership_generation != generation || cursor.filter != filter {
                    return Err(Error::Restart);
                }
                let address = cursor.after.parse::<StageAddress>().map_err(|_| Error::Restart)?;
                if !self.bindings.contains_key(&address)
                    || project.is_some_and(|p| p != address.project())
                {
                    return Err(Error::Restart);
                }
                Excluded(address)
            }
            None => Unbounded,
        };
        let mut iter = self
            .bindings
            .range((after, Unbounded))
            .filter(|(addr, _)| project.is_none_or(|p| addr.project() == p))
            .map(|(_, binding)| binding);
        let items: Vec<_> = iter.by_ref().take(limit).cloned().collect();
        let next = match (iter.next(), items.last()) {
            (Some(_), Some(last)) => Some(
                Cursor {
                    after: last.address().to_string(),
                    filter,
                    membership_generation: generation,
                }
                .encode()?,
            ),
            _ => None,
        };
        Ok(Page { items, next })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: String,
    filter: String,
    membership_generation: u64,
}

impl Cursor {
    fn encode(&self) -> Result<String, Error> {
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).map_err(|_| Error::Recovery)?))
    }
    fn decode(token: &str) -> Result<Self, Error> {
        if token.len() > 512 {
            return Err(Error::Restart);
        }
        let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| Error::Restart)?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Restart)?;
        if cursor.encode()? != token {
            return Err(Error::Restart);
        }
        Ok(cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn registration_replay_ignores_a_renamed_or_retired_live_binding() {
        let rows = include_str!("../../tests/fixtures/m32-1/v9/registry.jsonl");
        for name in ["renamed-replay", "retired-replay"] {
            let row = rows
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .find(|v| v["case"] == name)
                .unwrap();
            let before = &row["input"]["before"];
            let register: Register =
                serde_json::from_value(row["input"]["request"].clone()).unwrap();
            let mut state = State {
                metadata: Some(Metadata {
                    store: register.store,
                    default_project: serde_json::from_value(before["default_project"].clone())
                        .unwrap(),
                    membership_generation: before["membership_generation"].as_u64().unwrap(),
                }),
                ..State::default()
            };
            state.record(
                register.request,
                serde_json::from_value(before["receipt"].clone()).unwrap(),
            );
            if let Some(current) = before.get("binding") {
                let binding: StageBinding = serde_json::from_value(current.clone()).unwrap();
                state.stages.insert(binding.stage(), binding.generation());
                state.bindings.insert(binding.address().clone(), binding);
            }
            let result = state.register(register).unwrap();
            assert_eq!(serde_json::to_value(result).unwrap(), row["expect"]["ok"]);
        }
    }
}
