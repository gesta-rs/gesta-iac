//! Read-only identity proposals for legacy snapshots. No registration, lease or upgrade.

use std::collections::{BTreeMap, BTreeSet};

use crate::identity::{AddressError, ResourceId, ResourcePath, Segment};
use crate::outputs::Record;
use crate::seal::{KeyWrapper, Keyring, OpenKeyring};
use crate::state::Codec;
use crate::{
    GeneratedSecret, Resource, ResourceState, StageAddress, StageId, StateStore, StoreError,
};

/// Caller-supplied candidates for one original stack and stage. Keep this proposal for replay.
/// The old object locator is opaque. It need not be derivable from either address or id.
pub struct Proposal {
    pub address: StageAddress,
    pub locator: String,
    pub stage: StageId,
    /// Exact legacy fqn to proposed logical id, independent of enumeration order.
    pub ids: BTreeMap<String, ResourceId>,
}

/// The original row holds the lookup inputs, prior baseline and copy policies. In particular,
/// older instance ids need not conform to the encoding used for newly provisioned copies.
pub struct MappedResource {
    pub path: ResourcePath,
    pub source: ResourceState,
    pub upstream: Vec<ResourceId>,
    /// One list per generation, in `source.old` order.
    pub old_upstream: Vec<Vec<ResourceId>>,
}

/// Facts that resolved props and output values cannot establish, even on an edgeless stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    RecordedReferences,
    ExternalReads,
    OutputProducers,
}

/// An inventory, not an executable graph. Rows and outputs can contain cleartext secrets.
pub struct Mapping<'a> {
    pub proposal: &'a Proposal,
    pub resources: BTreeMap<ResourceId, MappedResource>,
    pub unknown: [Unknown; 3],
    outputs: Option<Record>,
}

impl Mapping<'_> {
    /// The original deployment timestamp and resolved outputs, if the stage published them.
    pub fn outputs(&self) -> Option<(u64, &BTreeMap<String, serde_json::Value>)> {
        self.outputs.as_ref().map(|record| (record.deployed_at, &record.outputs))
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Address(#[from] AddressError),
    #[error("legacy proposal does not match the stage inventory")]
    InventoryMismatch,
    #[error("legacy proposal assigns one logical id to multiple rows")]
    DuplicateId,
    #[error("unsupported legacy resource type at {0}")]
    UnsupportedType(String),
    #[error("unresolved legacy edge from {from} to {to}")]
    Unresolved { from: String, to: String },
    #[error("ambiguous legacy instance at {0}")]
    AmbiguousInstance(String),
}

impl Proposal {
    /// Read under the original address. Supply a stable snapshot and supported provider tokens.
    /// Opening the keyring directly never finishes a pending rotation.
    pub async fn read<S: StateStore>(
        &self,
        store: &S,
        wrappers: &[&dyn KeyWrapper],
        supported: &[&str],
    ) -> Result<Mapping<'_>, Error> {
        let address = &self.address;
        address.require_default()?;
        let sealer = match store.keyring(address).await? {
            None => None,
            Some(bytes) => {
                let ring = Keyring::parse(address, &bytes).map_err(StoreError::from)?;
                let open =
                    OpenKeyring::open(address, ring, wrappers).await.map_err(StoreError::from)?;
                Some(open.sealer())
            }
        };
        let codec = Codec::new(address, sealer);
        let rows = store.list(address).await?;
        if rows.len() != self.ids.len() {
            return Err(Error::InventoryMismatch);
        }
        let mut resources = BTreeMap::new();
        for (fqn, bytes) in rows {
            // Decode checks the storage key against the row's own fqn.
            let source = codec.decode(&fqn, &bytes)?;
            let &id = self.ids.get(&source.fqn).ok_or(Error::InventoryMismatch)?;
            let segment = Segment::new(&source.resource_type, &source.fqn)?;
            let token = segment.token.as_str();
            if token != GeneratedSecret::TYPE
                && (token.split('.').next() == Some("Gesta") || !supported.contains(&token))
            {
                return Err(Error::UnsupportedType(fqn));
            }
            let path = ResourcePath::new(vec![segment])?;
            let upstream = self.resolve(&fqn, &source.upstream)?;
            let mut old_upstream = Vec::with_capacity(source.old.len());
            let mut instances = BTreeSet::new();
            for copy in &source.old {
                if copy.instance_id == source.instance_id || !instances.insert(&copy.instance_id) {
                    return Err(Error::AmbiguousInstance(fqn));
                }
                old_upstream.push(self.resolve(&fqn, &copy.upstream)?);
            }
            let mapped = MappedResource { path, source, upstream, old_upstream };
            if resources.insert(id, mapped).is_some() {
                return Err(Error::DuplicateId);
            }
        }
        let outputs = store.outputs(address).await?;
        let outputs = outputs.as_deref().map(|bytes| Record::decode(&codec, bytes)).transpose()?;
        Ok(Mapping {
            proposal: self,
            resources,
            unknown: [
                Unknown::RecordedReferences,
                Unknown::ExternalReads,
                Unknown::OutputProducers,
            ],
            outputs,
        })
    }

    fn resolve(&self, from: &str, edges: &[String]) -> Result<Vec<ResourceId>, Error> {
        edges
            .iter()
            .map(|to| {
                self.ids
                    .get(to)
                    .copied()
                    .ok_or_else(|| Error::Unresolved { from: from.to_owned(), to: to.clone() })
            })
            .collect()
    }
}
