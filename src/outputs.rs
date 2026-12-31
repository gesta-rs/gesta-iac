//! The outputs record a deploy leaves for other stages, and the stack references that read it.

use std::any::TypeId;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::StageAddress;
use crate::input::{Input, Reference, pick, references};
use crate::seal::{KeyWrapper, Keyring, OpenKeyring, SealError};
use crate::secret::{SECRET_KEY, Secret, secret_in};
use crate::state::{Codec, OUTPUTS_NAME, StateStore, StoreError};

/// The format of the outputs record this version writes, and the newest it reads.
pub(crate) const RECORD_FORMAT: u32 = 1;

/// A stage's outputs as its last fully successful deploy resolved them, sealed like a row under
/// the name `.outputs`. A secret output holds its value here: secret outputs need sealed state.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub format: u32,
    /// When the record was written, in milliseconds since the Unix epoch.
    pub deployed_at: u64,
    pub outputs: BTreeMap<String, Json>,
}

impl std::fmt::Debug for Record {
    // Secret outputs hold their values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Record")
            .field("format", &self.format)
            .field("deployed_at", &self.deployed_at)
            .field("outputs", &self.outputs.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Record {
    /// The record for `outputs` (resolved, as a report holds them). Secret outputs carry their
    /// values when `sealed` and the value is known to this process.
    pub(crate) fn new(outputs: &BTreeMap<String, Json>, sealed: bool, deployed_at: u64) -> Self {
        let outputs = outputs
            .iter()
            .map(|(name, value)| {
                let kept = match secret_in(value) {
                    Some(secret) => {
                        let mut inner = Map::new();
                        inner.insert("name".into(), secret.name().into());
                        inner.insert("sha256".into(), secret.sha256().into());
                        if let Some(text) = sealed.then(|| secret.reveal().ok()).flatten() {
                            inner.insert("value".into(), text.into());
                        }
                        let mut outer = Map::new();
                        outer.insert(SECRET_KEY.into(), Json::Object(inner));
                        Json::Object(outer)
                    }
                    None => value.clone(),
                };
                (name.clone(), kept)
            })
            .collect();
        Self { format: RECORD_FORMAT, deployed_at, outputs }
    }

    pub(crate) fn encode(&self, codec: &Codec) -> Result<Vec<u8>, StoreError> {
        let json = serde_json::to_vec(self).map_err(|e| StoreError::Corrupt {
            at: format!("the outputs record of {}", codec.stage()),
            message: e.to_string(),
        })?;
        codec.seal_record(OUTPUTS_NAME, &json)
    }

    pub(crate) fn decode(codec: &Codec, stored: &[u8]) -> Result<Self, StoreError> {
        let corrupt = |message: String| StoreError::Corrupt {
            at: format!("the outputs record of {}", codec.stage()),
            message,
        };
        let json = codec.open_record(OUTPUTS_NAME, stored)?;
        let record: Self = serde_json::from_slice(&json).map_err(|e| corrupt(e.to_string()))?;
        if record.format > RECORD_FORMAT {
            return Err(corrupt(format!(
                "written in format {}, but this version reads up to {RECORD_FORMAT}",
                record.format
            )));
        }
        Ok(record)
    }
}

/// Another stage's outputs, for use as [`Input`]s in this stack's props
/// ([`Stack::reference`](crate::Stack::reference)). Plans read them from the stage's outputs
/// record, which its last fully successful deploy wrote.
#[derive(Clone, Debug)]
pub struct StackRef {
    fqn: String,
}

impl StackRef {
    pub(crate) fn new(
        project: Option<&str>,
        stack: &str,
        stage: &str,
        errors: &mut Vec<String>,
    ) -> Self {
        let mut fqn = match project {
            Some(project) => format!("@{project}/{stack}/{stage}"),
            None => format!("@{stack}/{stage}"),
        };
        if let Err(e) =
            project.into_iter().chain([stack, stage]).try_for_each(crate::identity::check_name)
        {
            errors.push(format!("cannot reference {}: {e}", fqn.strip_prefix('@').unwrap_or(&fqn)));
            // A slash inside a relative name must not turn it into a valid qualified read.
            if stack.contains('/') || stage.contains('/') {
                fqn = fqn.replace('/', "%2F");
            }
        }
        Self { fqn }
    }

    /// The supplied spelling: `stack/stage` or `project/stack/stage`.
    pub fn stage(&self) -> &str {
        self.fqn.strip_prefix('@').unwrap_or(&self.fqn)
    }

    /// The output at `path`: its name, then keys and array indices inside its value, joined by
    /// `.` (`"url"`, `"routes.0"`). Read a secret output as an `Input<Secret>`; it arrives as a
    /// [`Secret`] named `project/stack/stage:name`. Plans refuse a secret read as anything else, and a
    /// plain value read as a `Secret`.
    pub fn output<T: 'static>(&self, path: &str) -> Input<T> {
        Input::Ref(Reference {
            target: None,
            evaluation: None,
            fqn: self.fqn.clone(),
            path: path.split('.').map(str::to_owned).collect(),
            secret: TypeId::of::<T>() == TypeId::of::<Secret>(),
            recorded: false,
        })
    }
}

/// Whether `reference` points into another stage's outputs.
pub(crate) fn is_external(reference: &Reference) -> bool {
    reference.fqn.starts_with('@')
}

/// A stage a plan read outputs from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// The resolved `project/stack/stage` address.
    pub stage: String,
    /// When its outputs record was written, in milliseconds since the Unix epoch.
    pub deployed_at_ms: u64,
    /// The outputs read, by name, and whether each is secret.
    pub outputs: Vec<(String, bool)>,
}

/// What a plan read from other stages: the values its references resolve to, and the stages.
#[derive(Clone, Debug, Default)]
pub(crate) struct Externals {
    pub values: BTreeMap<Reference, Json>,
    pub reads: Vec<Read>,
}

impl Externals {
    pub(crate) fn get(&self, reference: &Reference) -> Option<Json> {
        self.values.get(reference).cloned()
    }
}

pub(crate) fn group<'j>(
    project: &str,
    json: impl Iterator<Item = &'j Json>,
) -> (BTreeMap<StageAddress, Vec<Reference>>, Vec<String>) {
    let mut by_stage: BTreeMap<StageAddress, Vec<Reference>> = BTreeMap::new();
    let mut errors = Vec::new();
    for reference in json.flat_map(references).filter(is_external) {
        let name = reference.fqn.strip_prefix('@').unwrap_or(&reference.fqn);
        let address = match name.split_once('/') {
            Some((stack, stage)) if !stage.contains('/') => {
                crate::StackAddress::new(project, stack).and_then(|s| StageAddress::new(s, stage))
            }
            _ => name.parse(),
        };
        let Ok(address) = address else {
            errors.push(format!(
                "{name:?} is not a stage (write it as stack/stage or project/stack/stage)"
            ));
            continue;
        };
        let refs = by_stage.entry(address).or_default();
        if !refs.contains(&reference) {
            refs.push(reference);
        }
    }
    (by_stage, errors)
}

/// Read every stage that the references in `json` point into, opening each outputs record with
/// `wrappers`. Every problem is returned, so a plan reports them together.
pub(crate) async fn read<'j, S: StateStore>(
    store: &S,
    project: &str,
    json: impl Iterator<Item = &'j Json>,
    wrappers: &[&dyn KeyWrapper],
) -> (Externals, Vec<String>) {
    let (by_stage, mut errors) = group(project, json);
    let mut externals = Externals::default();
    for (stage, refs) in by_stage {
        match read_stage(store, stage, &refs, wrappers).await {
            Ok((values, read)) => {
                externals.values.extend(values);
                externals.reads.push(read);
            }
            Err(mut problems) => errors.append(&mut problems),
        }
    }
    (externals, errors)
}

async fn read_stage<S: StateStore>(
    store: &S,
    stage: StageAddress,
    refs: &[Reference],
    wrappers: &[&dyn KeyWrapper],
) -> Result<(BTreeMap<Reference, Json>, Read), Vec<String>> {
    let one = |message: String| vec![message];
    // A stage marked as moved is read where it went, never here.
    match store.moved(&stage).await {
        Ok(None) => {}
        Ok(Some(to)) => {
            let moved = StoreError::Moved { stage: stage.to_string(), to };
            return Err(one(format!("cannot read the outputs of {stage}: {moved}")));
        }
        Err(e) => return Err(one(format!("cannot read the outputs of {stage}: {e}"))),
    }
    let stored = match store.outputs(&stage).await {
        Ok(Some(stored)) => stored,
        Ok(None) => return Err(one(format!("{stage} has no outputs: has it been deployed?"))),
        Err(e) => return Err(one(format!("cannot read the outputs of {stage}: {e}"))),
    };
    let ring = match store.keyring(&stage).await {
        Ok(None) => None,
        Ok(Some(bytes)) => {
            let keyring = Keyring::parse(&stage, &bytes).map_err(|e| one(e.to_string()))?;
            let ids = keyring.wrapper_ids().join(", ");
            let opened = OpenKeyring::open(&stage, keyring, wrappers).await;
            Some(opened.map_err(|e| match e {
                SealError::NoKey(_) => {
                    one(format!("no key opens {stage} (its keyring holds {ids})"))
                }
                other => one(other.to_string()),
            })?)
        }
        Err(e) => return Err(one(format!("cannot read the keyring of {stage}: {e}"))),
    };
    let codec = Codec::new(&stage, ring.as_ref().map(OpenKeyring::sealer));
    let record = Record::decode(&codec, &stored).map_err(|e| one(e.to_string()))?;

    let mut values = BTreeMap::new();
    let mut read = Vec::new();
    let mut errors = Vec::new();
    for reference in refs {
        match resolve(&stage, &record, reference) {
            Ok((value, secret)) => {
                values.insert(reference.clone(), value);
                if let Some(output) = reference.path.first() {
                    read.push((output.clone(), secret));
                }
            }
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    read.sort();
    read.dedup();
    Ok((
        values,
        Read { stage: stage.to_string(), deployed_at_ms: record.deployed_at, outputs: read },
    ))
}

/// The value `reference` reads from `record`, and whether it is a secret.
fn resolve(
    stage: &StageAddress,
    record: &Record,
    reference: &Reference,
) -> Result<(Json, bool), String> {
    let Some((name, rest)) = reference.path.split_first() else {
        return Err(format!("a reference to {stage} names no output"));
    };
    let Some(output) = record.outputs.get(name) else {
        return Err(format!("{stage} has no output {name:?}"));
    };
    let secret = output
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get(SECRET_KEY))
        .and_then(Json::as_object);
    match (secret, reference.secret) {
        (None, true) => Err(format!("output {name:?} of {stage} is not secret")),
        (Some(_), false) => {
            Err(format!("output {name:?} of {stage} is secret: read it as a Secret"))
        }
        (Some(_), true) if !rest.is_empty() => {
            Err(format!("{stage} has no output {:?}", reference.path.join(".")))
        }
        (Some(inner), true) => {
            let Some(value) = inner.get("value").and_then(Json::as_str) else {
                return Err(format!(
                    "output {name:?} of {stage} has no value in its record; deploy {stage} again"
                ));
            };
            let secret = Secret::new(format!("{stage}:{name}"), value);
            let json = serde_json::to_value(&secret).map_err(|e| e.to_string())?;
            Ok((json, true))
        }
        (None, false) => match pick(output, rest) {
            Some(value) => Ok((value.clone(), false)),
            None => Err(format!("{stage} has no output {:?}", reference.path.join("."))),
        },
    }
}
