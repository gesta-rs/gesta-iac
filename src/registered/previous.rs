use super::Error;
use crate::{
    Generation, Removal, ResourceState, STATE_FORMAT, Status,
    identity::{InstanceId, ResourceAddress, ResourceId, ResourcePath},
    record::{Map, Record, Value},
    reservation::{DeclarationIndex, Pin, Row, Status as Publication},
};
use serde_json::Value as Json;
use std::collections::BTreeMap;

pub(super) struct Previous {
    pub record: Record,
    pub path: ResourcePath,
    parent: Option<ResourceId>,
    pub upstream: Vec<ResourceId>,
    pub row: ResourceState,
    pub safeguard: Removal,
    pub protected_old: bool,
}

fn field<'a>(map: &'a Map, name: &str) -> Result<&'a Value, Error> {
    map.get(name).ok_or(Error::Inventory)
}

fn json(copy: &Map, key: &str) -> Result<Json, Error> {
    let value = serde_json::from_slice(field(copy, key)?.bytes()?).map_err(|_| Error::Inventory)?;
    if !crate::input::references(&value).is_empty() {
        return Err(Error::Inventory);
    }
    Ok(value)
}

// A captured protection always refuses destruction, including when removal is retain.
fn policy(value: &Value) -> Result<Removal, Error> {
    let map = value.map()?;
    Ok(if field(map, "protect")? == &Value::Bool(true) {
        Removal::Protect
    } else if field(map, "removal")?.text()? == "retain" {
        Removal::Retain
    } else {
        Removal::Destroy
    })
}

fn id(value: &Value) -> Result<ResourceId, Error> {
    value.text()?.parse().map_err(|_| Error::Inventory)
}

fn path<'a>(index: &'a DeclarationIndex, mut row: &'a Row) -> Result<ResourcePath, Error> {
    let mut segments = vec![row.key().segment.clone()];
    while let Some(parent) = row.key().parent {
        row = index.by_resource(parent).ok_or(Error::Inventory)?;
        segments.push(row.key().segment.clone());
    }
    segments.reverse();
    ResourcePath::new(segments).map_err(|_| Error::Inventory)
}

impl Previous {
    fn open(index: &DeclarationIndex, slot: &Row, payload: Map) -> Result<Self, Error> {
        let record = Record::new("resource", payload, Map::new(), true)?;
        let data = record.payload()?;
        let key = slot.key();
        let parent = match field(data, "parent")? {
            Value::Null => None,
            value => Some(id(value)?),
        };
        if id(field(data, "id")?)? != slot.resource()
            || parent != key.parent
            || field(data, "type")?.text()? != key.segment.token.as_str()
            || field(data, "name")?.text()? != key.segment.name.as_str()
            || field(data, "kind")?.text()? != "provider"
        {
            return Err(Error::Inventory);
        }
        let current = field(data, "current")?.map()?;
        let instance_id = field(current, "instance")?.text()?;
        if instance_id.parse::<InstanceId>().ok() != slot.instance() {
            return Err(Error::Inventory);
        }
        let path = path(index, slot)?;
        let upstream =
            field(data, "upstream")?.array()?.iter().map(id).collect::<Result<Vec<_>, _>>()?;
        let removal = policy(field(data, "policy")?)?;
        let safeguard = policy(field(current, "safeguard")?)?;
        let mut protected_old = false;
        let mut old = Vec::new();
        for copy in field(data, "old")?.array()? {
            let copy = copy.map()?;
            let captured = policy(field(copy, "safeguard")?)?;
            protected_old |= captured == Removal::Protect;
            old.push(Generation {
                instance_id: field(copy, "instance")?.text()?.to_owned(),
                props: json(copy, "props")?,
                attrs: Some(json(copy, "attrs")?),
                upstream: Vec::new(),
                retained: captured == Removal::Retain || removal == Removal::Retain,
            });
        }
        // Preflight accepts a ResourceState view. It is never stored or used for matching.
        let row = ResourceState {
            format: STATE_FORMAT,
            fqn: path.to_string(),
            resource_type: key.segment.token.as_str().to_owned(),
            instance_id: instance_id.to_owned(),
            status: Status::Created,
            props: json(current, "props")?,
            attrs: Some(json(current, "attrs")?),
            upstream: upstream.iter().map(ToString::to_string).collect(),
            prior: None,
            old,
            delete_first: false,
            removal,
        };
        Ok(Self { record, path, parent, upstream, row, safeguard, protected_old })
    }

    pub fn check(&self, slot: &Row) -> Result<(), Error> {
        if self.row.instance_id.parse::<InstanceId>().ok() != slot.instance()
            || self.parent != slot.key().parent
            || self.path.segments().last() != Some(&slot.key().segment)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

pub(super) fn open(
    pin: &Pin,
    index: &DeclarationIndex,
    mut payloads: BTreeMap<ResourceId, Map>,
) -> Result<BTreeMap<ResourceId, Previous>, Error> {
    let mut previous = BTreeMap::new();
    for slot in index.rows().filter(|r| r.status() == Publication::Published) {
        let id = slot.resource();
        let prior = Previous::open(index, slot, payloads.remove(&id).ok_or(Error::Inventory)?)?;
        ResourceAddress::check_size(pin.binding.address(), &prior.path)
            .map_err(|_| Error::Inventory)?;
        previous.insert(id, prior);
    }
    if !payloads.is_empty() {
        return Err(Error::Inventory);
    }
    Ok(previous)
}
