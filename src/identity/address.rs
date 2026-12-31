use super::ResourceId;
use crate::{MAX_NAME_LEN, names::check_id};
use std::{borrow::Cow, fmt, str::FromStr};

const ADDRESS_BYTES: usize = 4096;
pub(crate) const MAX_DEPTH: usize = 32;

/// Address validation and lookup failures. Ambiguity lists canonical addresses in byte order.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressError {
    #[error("invalid_name")]
    InvalidName,
    #[error("invalid_type")]
    InvalidType,
    #[error("reserved_namespace")]
    ReservedNamespace,
    #[error("address_too_long")]
    AddressTooLong,
    #[error("local_too_long")]
    LocalTooLong,
    #[error("too_deep")]
    TooDeep,
    #[error("noncanonical")]
    Noncanonical,
    #[error("invalid_escape")]
    InvalidEscape,
    #[error("invalid_utf8")]
    InvalidUtf8,
    #[error("not_found")]
    NotFound,
    #[error("ambiguous")]
    Ambiguous(Vec<String>),
    #[error("duplicate")]
    Duplicate,
}

pub(crate) fn check_name(s: &str) -> Result<(), AddressError> {
    if s.len() > MAX_NAME_LEN || s.contains('/') || check_id(s).is_err() {
        return Err(AddressError::InvalidName);
    }
    Ok(())
}

pub(crate) fn name(s: &str) -> Result<Box<str>, AddressError> {
    check_name(s)?;
    Ok(s.into())
}

/// A stack selected by project and stack name within one store.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StackAddress {
    project: Box<str>,
    stack: Box<str>,
}

impl StackAddress {
    pub fn new(project: &str, stack: &str) -> Result<Self, AddressError> {
        Ok(Self { project: name(project)?, stack: name(stack)? })
    }

    pub fn project(&self) -> &str {
        &self.project
    }
    pub fn stack(&self) -> &str {
        &self.stack
    }
}

impl FromStr for StackAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (project, stack) = s.split_once('/').ok_or(AddressError::InvalidName)?;
        Self::new(project, stack)
    }
}

impl fmt::Display for StackAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.project, self.stack)
    }
}

/// A deployment selected by `project/stack/stage`. A rename changes this address, not its id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageAddress {
    stack: StackAddress,
    stage: Box<str>,
}

impl StageAddress {
    /// The project provisioned at bootstrap and selected by two-name programs.
    pub const DEFAULT_PROJECT: &'static str = "default";

    /// Validate the three names separately. A slash cannot change the project.
    pub fn in_project(project: &str, stack: &str, stage: &str) -> Result<Self, AddressError> {
        Self::new(StackAddress::new(project, stack)?, stage)
    }

    pub fn new(stack: StackAddress, stage: &str) -> Result<Self, AddressError> {
        Ok(Self { stack, stage: name(stage)? })
    }

    /// The project used by existing two-name programs and legacy stores.
    pub fn in_default(
        stack: impl AsRef<str>,
        stage: impl AsRef<str>,
    ) -> Result<Self, AddressError> {
        Self::in_project(Self::DEFAULT_PROJECT, stack.as_ref(), stage.as_ref())
    }

    pub fn project(&self) -> &str {
        self.stack.project()
    }

    /// The stack name without its project, for existing physical names and markers.
    pub fn stack_name(&self) -> &str {
        self.stack.stack()
    }

    pub fn stack(&self) -> &StackAddress {
        &self.stack
    }
    pub fn stage(&self) -> &str {
        &self.stage
    }
}

impl FromStr for StageAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (stack, stage) = s.rsplit_once('/').ok_or(AddressError::InvalidName)?;
        Self::new(stack.parse()?, stage)
    }
}

impl fmt::Display for StageAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.stack, self.stage)
    }
}

/// A persisted type token. Namespace ownership is checked separately from syntax.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeToken(Box<str>);

impl FromStr for TypeToken {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > 128
            || !s.split('.').all(|part| {
                let mut chars = part.bytes();
                chars.next().is_some_and(|b| b.is_ascii_alphabetic())
                    && chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        {
            return Err(AddressError::InvalidType);
        }
        Ok(Self(s.into()))
    }
}

impl TypeToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Check against all registered provider namespaces, including unloaded providers.
    pub fn check_component<'a>(
        &self,
        providers: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), AddressError> {
        let (namespace, _) = self.0.split_once('.').ok_or(AddressError::InvalidType)?;
        if namespace == "Gesta" || providers.into_iter().any(|p| p == namespace) {
            return Err(AddressError::ReservedNamespace);
        }
        Ok(())
    }
}

/// A decoded local name. A slash in a name never creates a parent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceName(Box<str>);

impl ResourceName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ResourceName {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > 512 {
            return Err(AddressError::LocalTooLong);
        }
        check_id(s).map_err(|_| AddressError::InvalidName)?;
        Ok(Self(s.into()))
    }
}

/// One typed sibling, shared by declaration keys and address paths.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct Segment {
    pub token: TypeToken,
    pub name: ResourceName,
}

impl Segment {
    /// Construct from decoded parts, not percent-encoded selector text.
    pub fn new(token: &str, name: &str) -> Result<Self, AddressError> {
        Ok(Self { token: token.parse()?, name: name.parse()? })
    }
}

/// Persistent key within one stage. Top-level declarations have no parent id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct ResourceKey {
    pub parent: Option<ResourceId>,
    pub segment: Segment,
}

impl ResourceKey {
    pub fn new(parent: Option<ResourceId>, segment: Segment) -> Self {
        Self { parent, segment }
    }
}

/// The nonempty typed path from a root to a resource, including the resource itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourcePath(Vec<Segment>);

impl ResourcePath {
    pub fn new(segments: Vec<Segment>) -> Result<Self, AddressError> {
        if segments.is_empty() {
            return Err(AddressError::InvalidName);
        }
        if segments.len() > MAX_DEPTH {
            return Err(AddressError::TooDeep);
        }
        Ok(Self(segments))
    }

    pub fn segments(&self) -> &[Segment] {
        &self.0
    }
}

fn decode(part: &str) -> Result<Cow<'_, str>, AddressError> {
    if !part.contains('%') {
        return Ok(Cow::Borrowed(part));
    }
    let mut bytes = part.bytes();
    let mut decoded = Vec::with_capacity(part.len());
    while let Some(b) = bytes.next() {
        if b != b'%' {
            decoded.push(b);
            continue;
        }
        let mut digit = || match bytes.next() {
            Some(d @ b'0'..=b'9') => Ok(d - b'0'),
            Some(d @ b'A'..=b'F') => Ok(d - b'A' + 10),
            Some(b'a'..=b'f') => Err(AddressError::Noncanonical),
            _ => Err(AddressError::InvalidEscape),
        };
        let value = digit()? * 16 + digit()?;
        if value.is_ascii_alphanumeric() || matches!(value, b'.' | b'_' | b'-' | b'~') {
            return Err(AddressError::Noncanonical);
        }
        decoded.push(value);
    }
    String::from_utf8(decoded).map(Cow::Owned).map_err(|_| AddressError::InvalidUtf8)
}

impl FromStr for ResourcePath {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > ADDRESS_BYTES {
            return Err(AddressError::AddressTooLong);
        }
        let mut segments = Vec::new();
        for part in s.split('/') {
            if segments.len() == MAX_DEPTH {
                return Err(AddressError::TooDeep);
            }
            let (token, name) = part.split_once('=').ok_or(AddressError::InvalidName)?;
            segments.push(Segment::new(&decode(token)?, &decode(name)?)?);
        }
        Self::new(segments)
    }
}

impl fmt::Display for ResourcePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, segment) in self.0.iter().enumerate() {
            if i != 0 {
                f.write_str("/")?;
            }
            write!(f, "{}=", segment.token.as_str())?;
            for (j, part) in segment.name.as_str().split('/').enumerate() {
                if j != 0 {
                    f.write_str("%2F")?;
                }
                f.write_str(part)?;
            }
        }
        Ok(())
    }
}

/// Canonical typed address within a store, not a durable row key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceAddress {
    stage: StageAddress,
    path: ResourcePath,
}

impl ResourceAddress {
    pub fn new(stage: StageAddress, path: ResourcePath) -> Result<Self, AddressError> {
        Self::check_size(&stage, &path)?;
        Ok(Self { stage, path })
    }

    pub(crate) fn check_size(
        stage: &StageAddress,
        path: &ResourcePath,
    ) -> Result<(), AddressError> {
        let mut len = stage.stack.project.len() + stage.stack.stack.len() + stage.stage.len() + 4;
        for (i, segment) in path.0.iter().enumerate() {
            let name = segment.name.as_str();
            len += usize::from(i != 0)
                + segment.token.as_str().len()
                + 1
                + name.len()
                + 2 * name.matches('/').count();
        }
        if len > ADDRESS_BYTES {
            return Err(AddressError::AddressTooLong);
        }
        Ok(())
    }

    pub fn stage(&self) -> &StageAddress {
        &self.stage
    }
    pub fn path(&self) -> &ResourcePath {
        &self.path
    }
}

impl fmt::Display for ResourceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.stage, self.path)
    }
}

fn split_address(s: &str) -> Result<(StageAddress, &str), AddressError> {
    if s.len() > ADDRESS_BYTES {
        return Err(AddressError::AddressTooLong);
    }
    let (stage, path) = s.split_once("::").ok_or(AddressError::InvalidName)?;
    Ok((stage.parse()?, path))
}

impl FromStr for ResourceAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (stage, path) = split_address(s)?;
        Ok(Self { stage, path: path.parse()? })
    }
}

/// An exact typed path or a short name restricted to roots in the selected stage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResourceSelector {
    Exact(ResourceAddress),
    Root(StageAddress, ResourceName),
}

impl FromStr for ResourceSelector {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.contains('=') {
            return s.parse().map(Self::Exact);
        }
        let (stage, local) = split_address(s)?;
        if local.contains('/') {
            return Err(AddressError::Noncanonical);
        }
        Ok(Self::Root(stage, decode(local)?.parse()?))
    }
}

impl ResourceSelector {
    /// Return the matching address. Short names never choose between different root types.
    pub fn resolve<'a>(
        &self,
        addresses: impl IntoIterator<Item = &'a ResourceAddress>,
    ) -> Result<&'a ResourceAddress, AddressError> {
        let mut matches = addresses.into_iter().filter(|address| match self {
            Self::Exact(target) => *address == target,
            Self::Root(stage, name) => {
                &address.stage == stage
                    && matches!(address.path.segments(), [root] if &root.name == name)
            }
        });
        let first = matches.next().ok_or(AddressError::NotFound)?;
        let Some(second) = matches.next() else {
            return Ok(first);
        };
        let mut alternatives = vec![first.to_string(), second.to_string()];
        alternatives.extend(matches.map(ToString::to_string));
        alternatives.sort_unstable();
        if alternatives.windows(2).any(|pair| matches!(pair, [a,b] if a == b)) {
            return Err(AddressError::Duplicate);
        }
        Err(AddressError::Ambiguous(alternatives))
    }
}
