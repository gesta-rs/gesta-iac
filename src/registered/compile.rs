use super::{
    Action, Error, Grant, Json, Map, OperationId, Plan, Record, Registry, Removal, ResourceId,
    ResourcePath, Step, reservation,
};
use crate::{
    capacity::Base,
    dispatch::{Approvals, field},
    identity::{DispatchId, EvidenceId, InstanceId},
    record::{RecordKey, Slot, Value, transport},
    registry::DispatchBasis,
    reservation::{BoundPlan, Row},
};
use std::collections::BTreeMap;

/// One grant and key. Every registry transaction samples the clock independently.
pub struct Writer<'a> {
    pub registry: &'a Registry,
    pub grant: &'a Grant,
    pub key: &'a RecordKey<'a>,
    pub clock: &'a dyn Fn() -> u64,
}

/// Authenticated inputs collected under a remote lease. `read` returns bytes
/// from the pinned predecessor only. Nothing here authorizes a provider call.
pub struct PinnedWriter<'a> {
    pub grant: &'a Grant,
    pub key: &'a RecordKey<'a>,
    pub bindings: &'a crate::registry::ReferenceBindings,
    pub pin: &'a crate::registry::ReadPin,
    pub head: &'a Json,
    pub read: &'a dyn Fn(&str) -> Result<Vec<u8>, crate::dispatch::Error>,
}

/// Input to a pure provider quote. A pinned lookup cannot be changed in place.
pub struct Destination<'a> {
    pub path: &'a ResourcePath,
    pub resource: ResourceId,
    pub instance: InstanceId,
    pub scope: &'a [u8],
    pub props: &'a Json,
    pub pinned: Option<&'a [u8]>,
}

/// Lookup bytes and worst-case charges for one provider dispatch, including sealing.
pub struct Quote {
    pub lookup: Vec<u8>,
    pub locator_bytes: u64,
    pub outcome_bytes: u64,
}

/// Candidate identities and exact approvals. Compilation makes no durable reservation.
pub struct Batch<'a> {
    pub(super) base: Base,
    pub(super) pin: reservation::Pin,
    pub(super) providers: &'a super::Providers,
    pub(super) declarations: Vec<Row>,
    pub(super) bound: BoundPlan<'a>,
    pub(super) approvals: Approvals,
    pub(super) basis: DispatchBasis,
    // Existing owner generation and a sealed resource version, never a provider intent.
    pub(super) policies: BTreeMap<ResourceId, (u64, Vec<u8>)>,
    pub(super) copies: BTreeMap<DispatchId, EvidenceId>,
    pub(super) owners: BTreeMap<ResourceId, crate::ownership::Owner>,
    pub(super) prior_resources: u64,
    pub(super) prior_copies: u64,
    pub(super) maintenance: bool,
}
impl<'a> Batch<'a> {
    /// This batch releases old copies only. Replan against the resulting head
    /// before deploying new changes or removing the current copy.
    pub fn maintenance(&self) -> bool {
        self.maintenance
    }

    /// Provider instances used to approve this batch, including their original scopes.
    pub fn providers(&self) -> &crate::Providers {
        self.providers
    }
    pub fn approvals(&self) -> &Approvals {
        &self.approvals
    }
    pub fn bound(&self) -> &BoundPlan<'a> {
        &self.bound
    }
    pub fn declarations(&self) -> &[Row] {
        &self.declarations
    }
    pub fn predecessor(&self) -> &Base {
        &self.base
    }
    pub fn basis(&self) -> &DispatchBasis {
        &self.basis
    }
    pub fn evidence(&self, id: DispatchId) -> Option<EvidenceId> {
        self.copies.get(&id).copied()
    }
}

fn text(value: impl ToString) -> Value {
    Value::Text(value.to_string())
}
fn policy(removal: Removal) -> Value {
    Value::Map(Map::from([
        ("protect".into(), Value::Bool(removal == Removal::Protect)),
        ("removal".into(), text(if removal == Removal::Retain { "retain" } else { "destroy" })),
    ]))
}
fn instance(value: &Value) -> Result<InstanceId, Error> {
    field(value.map()?, "instance")?.text()?.parse().map_err(|_| Error::Inventory)
}

struct Call<'a> {
    step: &'a Step,
    id: ResourceId,
    token: &'a str,
    scope: &'a [u8],
    prior: Option<&'a Value>,
    proposal: Value,
    physical: Value,
    generation: Value,
    quote: Quote,
    evidence: Option<EvidenceId>,
}
impl Call<'_> {
    fn record(
        &self,
        operation: OperationId,
        stage: crate::StageId,
        head: &str,
        action: &str,
        dependencies: &[DispatchId],
    ) -> Result<(DispatchId, Record), Error> {
        let prior = self.prior.unwrap_or(&Value::Null);
        let destructive = matches!(action, "delete" | "cleanup" | "replace_delete_first");
        let target =
            instance(if destructive || action == "retain" { prior } else { &self.proposal })?;
        let dispatch = if dependencies.len() > 1 {
            Approvals::dependent_id(operation, self.id, target, action, dependencies)?
        } else {
            DispatchId::candidate().map_err(|_| reservation::Error::Allocation)?
        };
        let order = match action {
            "replace_create_first" => text("create_first"),
            "replace_delete_first" | "create_replacement" => text("delete_first"),
            _ => Value::Null,
        };
        let absent = matches!(action, "create" | "create_replacement");
        let preflight = Value::Map(Map::from([
            ("ownership".into(), text(if absent { "absent" } else { "ours" })),
            ("physical_id".into(), if absent { Value::Null } else { self.physical.clone() }),
        ]));
        let bounds = Value::Map(Map::from([
            ("locator_bytes".into(), Value::Uint(self.quote.locator_bytes)),
            ("outcome_bytes".into(), Value::Uint(self.quote.outcome_bytes)),
        ]));
        let fields = Map::from([
            ("stage".into(), text(stage)),
            ("operation".into(), text(operation)),
            ("resource".into(), text(self.id)),
            ("dispatch".into(), text(dispatch)),
            ("type".into(), text(self.token)),
            ("scope".into(), Value::Bytes(self.scope.to_vec())),
            ("prior".into(), prior.clone()),
            ("proposal".into(), self.proposal.clone()),
            ("instance".into(), text(target)),
            (
                "prior_instance".into(),
                self.prior.map(instance).transpose()?.map_or(Value::Null, text),
            ),
            ("action".into(), text(action)),
            ("maximum".into(), text(action)),
            (
                "policy".into(),
                policy(if action == "retain" { Removal::Retain } else { self.step.removal }),
            ),
            ("order".into(), order),
            (
                "destroys".into(),
                Value::Array(if destructive {
                    vec![text(format!("delete:{target}"))]
                } else {
                    vec![]
                }),
            ),
            ("preflight".into(), preflight),
            ("dependencies".into(), Value::Array(dependencies.iter().map(text).collect())),
            ("recorded_basis".into(), text(head)),
            ("provider_bounds".into(), bounds),
            ("owner_generation".into(), self.generation.clone()),
        ]);
        Ok((dispatch, Record::new("approved_intent", fields, Map::new(), true)?))
    }
}

impl<'a> Plan<'a> {
    /// Recheck the authenticated preview and allocate candidates under the current writer.
    /// Only literal inputs can be frozen. A dependency on a future value needs a later plan.
    /// When old copies remain, first compile one maintenance layer in reverse dependency
    /// order. A disposition describes one copy per owner and cannot also delete its successor.
    pub fn compile(
        &self,
        writer: &Writer<'_>,
        operation: OperationId,
        quote: impl FnMut(Destination<'_>) -> Result<Quote, Error>,
    ) -> Result<Batch<'a>, Error> {
        let binding = &self.pin.binding;
        let registry = writer.registry;
        let snapshot = registry.deployment_snapshot(binding, writer.key)?;
        self.check_scope(registry, writer.grant, &snapshot.pin, operation, writer.clock)?;
        let base = registry.current_base(binding)?;
        self.compile_from(
            snapshot,
            base,
            writer.key,
            operation,
            quote,
            |_, base, targets, affected| {
                registry.deployment_basis(binding, base, targets, affected)
            },
        )
    }

    /// Compile from a fresh snapshot acquired after the lease. Recheck the
    /// approved inventory and evidence, then seal the same requests as `compile`.
    pub fn compile_pinned(
        &self,
        writer: &PinnedWriter<'_>,
        snapshot: super::Snapshot,
        operation: OperationId,
        quote: impl FnMut(Destination<'_>) -> Result<Quote, Error>,
    ) -> Result<Batch<'a>, Error> {
        self.check_sample(writer.grant, &snapshot.pin, writer.bindings)?;
        let binding = &self.pin.binding;
        if writer.pin.stage != binding.stage()
            || !writer.key.bound_to(binding.stack(), binding.stage())
        {
            return Err(Error::Stale);
        }
        writer.grant.authorize(crate::registry::Action::Deploy, operation, None, None)?;
        self.compile_from(
            snapshot,
            writer.pin.base(),
            writer.key,
            operation,
            quote,
            |s, base, targets, affected| {
                DispatchBasis::from_pinned(writer.head, base, s, targets, affected, writer.read)
            },
        )
    }

    fn compile_from<'p>(
        &'p self,
        mut snapshot: super::Snapshot,
        base: Base,
        key: &RecordKey<'_>,
        operation: OperationId,
        mut quote: impl FnMut(Destination<'_>) -> Result<Quote, Error>,
        load: impl FnOnce(
            &super::Snapshot,
            &Base,
            &[(ResourceId, EvidenceId)],
            &mut dyn Iterator<Item = ResourceId>,
        ) -> Result<DispatchBasis, crate::registry::Error>,
    ) -> Result<Batch<'a>, Error> {
        let binding = &self.pin.binding;
        if !transport::matches_digest(&base.head, &self.pin.head) {
            return Err(Error::Stale);
        }
        let mut targets = Vec::new();
        let mut owners = BTreeMap::new();
        let mut maintenance = false;
        let mut blocked = std::collections::BTreeSet::new();
        for (&id, old) in &self.previous {
            if snapshot.resource(id).ok_or(Error::Stale)?.payload()? != old.record.payload()? {
                return Err(Error::Stale);
            }
            if !old.row.old.is_empty() {
                maintenance = true;
                blocked.extend(old.upstream.iter().copied());
            }
        }
        let mut declarations = Vec::new();
        let bound = if maintenance {
            BoundPlan::maintenance()
        } else {
            self.declarations(&snapshot.index)?.reserve(
                &mut snapshot.index,
                &self.pin,
                operation,
                |r| {
                    declarations.push(r.clone());
                    Ok(())
                },
            )?
        };
        let mut work = Vec::new();
        let mut policy_changes = Vec::new();
        for step in &self.steps {
            if maintenance
                && (step.props.is_some()
                    || !step.existing.is_some_and(|id| {
                        !blocked.contains(&id)
                            && self.previous.get(&id).is_some_and(|p| !p.row.old.is_empty())
                    }))
            {
                continue;
            }
            if !step.unknown.is_empty() {
                return Err(Error::Invalid(format!("{}: unresolved provider input", step.path)));
            }
            let entry = bound.get(&step.path);
            let id = step.existing.or_else(|| entry.map(|e| e.resource)).ok_or(Error::Inventory)?;
            let old =
                step.existing.map(|id| self.previous(id).ok_or(Error::Inventory)).transpose()?;
            let mut push = |action, prior: Option<&'p Value>| -> Result<(), Error> {
                let evidence = if let Some(copy) = prior {
                    let target = instance(copy)?;
                    let owner = snapshot.owner(id).ok_or(Error::Inventory)?;
                    if let std::collections::btree_map::Entry::Vacant(entry) = owners.entry(id) {
                        targets.extend(owner.instances().iter().map(|c| (id, c.evidence)));
                        entry.insert(owner.clone());
                    }
                    Some(
                        owner
                            .instances()
                            .iter()
                            .find(|c| c.id == target)
                            .ok_or(Error::Inventory)?
                            .evidence,
                    )
                } else {
                    None
                };
                work.push((step, entry, id, action, prior, evidence));
                Ok(())
            };
            let current = old.map(|p| field(p, "current")).transpose()?;
            match step.action {
                Action::Noop => {
                    let previous = self.previous.get(&id).ok_or(Error::Inventory)?;
                    if previous.row.removal != step.removal || previous.safeguard != step.removal {
                        let owner = snapshot.owner(id).ok_or(Error::Inventory)?;
                        let live = owner.instances().first().ok_or(Error::Inventory)?;
                        if live.id != instance(current.ok_or(Error::Inventory)?)? {
                            return Err(Error::Stale);
                        }
                        targets.push((id, live.evidence));
                        policy_changes.push((id, live.evidence, step.removal));
                    }
                }
                Action::Create => push("create", None)?,
                Action::Update => push("update", current)?,
                Action::Replace { delete_first } => push(
                    if delete_first { "replace_delete_first" } else { "replace_create_first" },
                    current,
                )?,
                Action::Cleanup { .. } | Action::Delete | Action::Forget => {
                    let old = old.ok_or(Error::Inventory)?;
                    let retain = step.action == Action::Forget
                        || step.removal == Removal::Retain
                        || self
                            .stack
                            .declared(&step.path)
                            .is_some_and(|d| d.removal == Removal::Retain);
                    if let Some(copy) = field(old, "old")?.array()?.first() {
                        let captured = field(copy.map()?, "safeguard")?.map()?;
                        let forget = retain || field(captured, "removal")?.text()? == "retain";
                        push(if forget { "retain" } else { "cleanup" }, Some(copy))?;
                    } else if !matches!(step.action, Action::Cleanup { .. }) {
                        push(if retain { "retain" } else { "delete" }, current)?;
                    }
                }
                Action::Adopt => return Err(Error::Ceiling(step.path.clone())),
            }
        }
        if maintenance && work.is_empty() {
            return Err(Error::Inventory);
        }
        let basis = load(&snapshot, &base, &targets, &mut work.iter().map(|row| row.2))?;
        let mut policies = BTreeMap::new();
        for (id, evidence, removal) in policy_changes {
            let (frame, _) = basis.frames(id, evidence).ok_or(Error::Inventory)?;
            let slot = Slot::new("resource", id, None)?;
            let prior = key.open(frame, &slot)?;
            let mut payload = prior.payload()?.clone();
            let Some(Value::Map(current)) = payload.get_mut("current") else {
                return Err(Error::Inventory);
            };
            current.insert("safeguard".into(), policy(removal));
            payload.insert("policy".into(), policy(removal));
            let frame = key.seal(&prior.with_payload(payload)?, &slot)?;
            policies.insert(id, (basis.generation(id).ok_or(Error::Inventory)?, frame));
        }
        let mut records = Vec::with_capacity(work.len());
        let mut copies = BTreeMap::new();
        let mut last = BTreeMap::new();
        let mut reverse = BTreeMap::<ResourceId, Vec<DispatchId>>::new();
        for (step, entry, id, action, prior, evidence) in work {
            let token = step.path.segments().last().ok_or(Error::Inventory)?.token.as_str();
            let scope = self
                .providers
                .registered(token)
                .ok_or_else(|| Error::Invalid(format!("missing journaled provider for {token}")))?
                .scope();
            let replacing = matches!(step.action, Action::Replace { .. });
            let pinned =
                prior.map(|p| Ok::<_, Error>(field(p.map()?, "lookup")?.bytes()?)).transpose()?;
            let target = if replacing {
                crate::names::new_instance_id(&id.to_string())
                    .parse()
                    .map_err(|_| reservation::Error::Allocation)?
            } else if let Some(old) = prior {
                instance(old)?
            } else {
                entry.ok_or(Error::Inventory)?.instance
            };
            let old_props;
            let props = if let Some(props) = &step.props {
                props
            } else {
                old_props = serde_json::from_slice(
                    field(prior.ok_or(Error::Inventory)?.map()?, "props")?.bytes()?,
                )
                .map_err(|_| Error::Inventory)?;
                &old_props
            };
            if !crate::input::references(props).is_empty() {
                return Err(Error::Ceiling(step.path.clone()));
            }
            let lookup = if replacing { None } else { pinned };
            let mut q = quote(Destination {
                path: &step.path,
                resource: id,
                instance: target,
                scope,
                props,
                pinned: lookup,
            })?;
            if lookup.is_some_and(|p| p != q.lookup)
                || q.lookup.is_empty()
                || q.lookup.len() as u64 > q.locator_bytes
                || q.outcome_bytes == 0
                || pinned.is_some_and(|p| p.len() as u64 > q.locator_bytes)
            {
                return Err(Error::Ceiling(step.path.clone()));
            }
            let proposal = if step.props.is_some() {
                Value::Map(Map::from([
                    ("instance".into(), text(target)),
                    ("lookup".into(), Value::Bytes(std::mem::take(&mut q.lookup))),
                    (
                        "props".into(),
                        Value::Bytes(serde_json::to_vec(props).map_err(|_| Error::Inventory)?),
                    ),
                    ("safeguard".into(), policy(step.removal)),
                ]))
            } else {
                Value::Null
            };
            let physical = if let Some(e) = evidence {
                let observation = basis
                    .prior(id, e, |p| key.open(p.evidence, &Slot::new("evidence", id, None)?))
                    .ok_or(Error::Inventory)??;
                let data = observation.payload()?;
                if field(data, "scope")?.bytes()? != scope
                    || field(data, "owner")?.text()? != "ours"
                    || field(data, "lookup")?.bytes()? != pinned.ok_or(Error::Inventory)?
                {
                    return Err(Error::Stale);
                }
                field(data, "physical_id")?.clone()
            } else {
                Value::Null
            };
            let call = Call {
                step,
                id,
                token,
                scope,
                prior,
                proposal,
                physical,
                generation: basis.generation(id).map_or(Value::Null, Value::Uint),
                quote: q,
                evidence,
            };
            let mut dependencies = if step.props.is_some() {
                entry
                    .ok_or(Error::Inventory)?
                    .upstream
                    .iter()
                    .filter_map(|id| last.get(id).copied())
                    .collect()
            } else {
                reverse.remove(&id).unwrap_or_default()
            };
            if let Some(&previous) = last.get(&id) {
                dependencies.push(previous)
            }
            dependencies.sort_unstable();
            dependencies.dedup();
            let mut add = |kind, deps: &[DispatchId]| -> Result<DispatchId, Error> {
                let (dispatch, record) =
                    call.record(operation, binding.stage(), &base.head, kind, deps)?;
                if let Some(e) = call.evidence {
                    basis
                        .prior(id, e, |p| p.verify(key, &base, record.payload()?))
                        .ok_or(Error::Inventory)??;
                    copies.insert(dispatch, e);
                }
                records.push(record);
                Ok(dispatch)
            };
            let mut dispatch = add(action, &dependencies)?;
            if action == "replace_delete_first" {
                dispatch = add("create_replacement", &[dispatch])?;
            }
            last.insert(id, dispatch);
            if let Some(old) = self.previous.get(&id) {
                for parent in &old.upstream {
                    reverse.entry(*parent).or_default().push(dispatch)
                }
            }
        }
        let approvals = Approvals::seal(binding, key, operation, records)?;
        Ok(Batch {
            base,
            pin: self.pin.clone(),
            owners,
            prior_resources: self.previous.len() as u64,
            prior_copies: snapshot.owners.values().try_fold(0u64, |n, owner| {
                n.checked_add(owner.instances().len() as u64)
                    .ok_or(crate::registry::Error::Capacity(crate::capacity::Error::Overflow))
            })?,
            maintenance,
            providers: self.providers,
            declarations,
            bound,
            approvals,
            basis,
            policies,
            copies,
        })
    }
}
