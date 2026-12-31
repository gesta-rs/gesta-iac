//! Store identities and typed resource addresses. Names select an object; they never supply its id.
//! A candidate becomes an identity only after the store accepts it.

mod address;
mod binding;
pub(crate) use address::{MAX_DEPTH, check_name, name};

pub use binding::{BindingError, StageBinding};

pub use address::{
    AddressError, ResourceAddress, ResourceKey, ResourceName, ResourcePath, ResourceSelector,
    Segment, StackAddress, StageAddress, TypeToken,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

/// The supplied text is not a canonical id of the requested kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_id")]
pub struct InvalidId;

struct TextVisitor<T>(std::marker::PhantomData<T>);

impl<T: FromStr<Err: fmt::Display>> serde::de::Visitor<'_> for TextVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a canonical identity string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<T, E> {
        value.parse().map_err(E::custom)
    }
}

macro_rules! text_codec {
    ($name:ident) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer.deserialize_str(TextVisitor(std::marker::PhantomData))
            }
        }
    };
}

macro_rules! logical_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u128);

        impl $name {
            /// Generate a candidate for conditional registration. The store must reject collisions.
            pub fn candidate() -> Result<Self, getrandom::Error> {
                let mut bytes = [0; 16];
                getrandom::fill(&mut bytes)?;
                Ok(Self(u128::from_be_bytes(bytes)))
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;

            fn from_str(s: &str) -> Result<Self, InvalidId> {
                if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(InvalidId);
                }
                u128::from_str_radix(s, 16).map(Self).map_err(|_| InvalidId)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:032x}", self.0)
            }
        }

        text_codec!($name);
    };
}

logical_id!(StoreId, "Authenticated identity of a state store, independent of its endpoint.");
logical_id!(ProjectId, "Project identity within a store.");
logical_id!(StackId, "Stack identity independent of its current name.");
logical_id!(StageId, "Identity of a registered deployment, not its named address.");
logical_id!(ResourceId, "Logical resource identity shared by its physical replacements.");
logical_id!(OperationId, "Identity shared by all attempts to complete one operation.");
logical_id!(DispatchId, "Identity of one provider call within a recoverable operation.");
logical_id!(EvidenceId, "Opaque pointer to one stage-owned observation of a physical copy.");
logical_id!(CapacityId, "One operation's reservation across the stage and registry pools.");
logical_id!(PinId, "One historical read of a stage snapshot.");
logical_id!(TicketId, "One conditional release of an immutable parent edge.");

/// One physical copy. Existing instance ids use sixteen lowercase base32 digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId([u8; 16]);

impl FromStr for InstanceId {
    type Err = InvalidId;

    fn from_str(s: &str) -> Result<Self, InvalidId> {
        let bytes: [u8; 16] = s.as_bytes().try_into().map_err(|_| InvalidId)?;
        if !bytes.iter().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
            return Err(InvalidId);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(str::from_utf8(&self.0).map_err(|_| fmt::Error)?)
    }
}

text_codec!(InstanceId);
text_codec!(ResourcePath);
