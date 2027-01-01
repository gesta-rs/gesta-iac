//! # gesta-iac
//!
//! Infrastructure as code for Gesta apps, after Alchemy's engine: a program declares
//! resources, the engine plans the difference from what it last deployed, and providers make the
//! cloud match.
//!
//! - [`Resource`] is a kind of infrastructure: its props, and the [`Resource::Attrs`] the cloud
//!   reports back. A [`Provider`] creates, updates and deletes it.
//! - A [`Stack`] holds the declared resources of one [`StageAddress`]. Props can reference other
//!   resources' attributes through [`Handle::output`] ([`Input::Ref`]); those references are the
//!   dependency graph.
//! - An [`Engine`] opens a [`Session`] (locking the stage), which [plans](Session::plan) and
//!   [applies](Session::apply), recording [`ResourceState`] rows in a [`StateStore`].
//!
//! [`identity`] defines the registry's opaque ids and typed address grammar. In particular,
//! [`StageId`] identifies a registered stage. [`StageAddress`] names it as `project/stack/stage`.
//! [`StageAddress::in_default`] selects the `default` project for an existing program.
//! [`StageBinding`] records the registry's resolution of an address, not write authority.
//!
//! ## How a run works
//!
//! Each declared resource gets a [`Decision`](Action) from its state row and a provider diff:
//! create, update, replace or nothing. When a resource's props reference something changing in
//! the same run, the diff sees that value as [`Input::Ref`] (known after apply), and the plan shows
//! whatever the provider decides from that.
//!
//! [`Provider::preflight`] can refuse an operation even when there is no diff. Planning and
//! apply both pass the stored row, including an interrupted attempt, its last successful
//! baseline and any copies still awaiting deletion. Apply checks resolved props before writing
//! the step's new state.
//!
//! The plan is a ceiling: the apply diffs again once every value is known, and may then do less
//! than planned but never more. A step that would now need something more destructive (an update
//! that turns out to be a replace) is refused with [`StepResult::ExceedsPlan`], nothing is deleted
//! in that run, and the next plan shows the replace for approval.
//!
//! Creates, updates and replaces run concurrently in dependency order; deletes of resources no longer declared, and of
//! the old copies a replace leaves, run after all of them have succeeded, each after whatever
//! referenced it.
//!
//! ## Crashes
//!
//! Before every provider call the engine writes the resource's row in an `-ing` [`Status`]
//! (`creating`, `updating`, `replacing`, `deleting`) together with the new copy's instance id.
//! After a crash, the next run finds the row and resumes: same instance id, so the provider can
//! find what was half made (see [`Cx::physical_name`]), and providers are idempotent, so repeating
//! a call that already took effect is harmless.
//!
//! ## Sealed state
//!
//! A stage's state can be encrypted under a data key, which key-encryption keys wrap ([`seal`]): a
//! state key, a passphrase, or a key that a service such as AWS KMS holds ([`kms`]). [`http`] and
//! [`oidc`] are what a service's crate sends its requests and signs in with.
//!
//! [`record`] defines the registry engine's private format 3 records and strict transport.
//! A journal read authenticates the destination before comparing the pinned index. This
//! codec does not change the current store format or migrate existing rows.
//!
//! ## The command line
//!
//! An infra binary hands its program to [`run`], which provides `plan`, `deploy`, `destroy`,
//! `outputs`, `unprotect` and `unlock` with state under [`STATE_DIR`].
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)
)]

mod apply;
pub mod capacity;
mod cli;
pub mod dispatch;
mod drift;
mod engine;
mod generated;
mod history;
pub mod http;
pub mod identity;
mod input;
pub mod kms;
pub mod legacy;
mod migrate;
mod names;
mod nuke;
pub mod oidc;
mod outputs;
pub mod ownership;
mod plan;
pub mod record;
pub mod registered;
pub mod registry;
pub mod reservation;
mod resource;
pub mod seal;
mod secret;
pub mod secrets;
mod select;
mod stack;
mod state;
pub mod style;

pub use apply::{Report, StepReport, StepResult};
pub use cli::{Cli, PromptFn, Runner, STATE_DIR, run};
pub use drift::{Difference, Drift, RowDrift, Verdict};
pub use engine::{DEFAULT_CONCURRENCY, Engine, Error, Forgot, PlanOptions, Session};
pub use generated::{
    GeneratedSecret, GeneratedSecretAttrs, MAX_GENERATED_BYTES, MIN_GENERATED_BYTES,
};
pub use history::{Change, OutputsChange, Restore, RowAt};
pub use identity::{StackAddress, StageAddress, StageBinding, StageId};
pub use input::{Input, REF_KEY, Reference, Unresolved};
pub use migrate::{Migrated, migrate};
pub use names::{InvalidName, MAX_NAME_LEN};
pub use nuke::{Entry as NukeEntry, Nuke, NukeOptions, NukeReport};
pub use outputs::{Read, StackRef};
pub use plan::{Action, Finding, Plan, Step, Summary};
pub use resource::{
    Cx, Detail, Diff, DiscoveryScope, Evidence, Listed, Nuking, Observed, Owner, Preflight, Prior,
    Provider, ProviderError, Providers, Resource,
};
pub use seal::Sealing;
pub use secret::{SECRET_KEY, Secret, SecretError};
pub use select::{
    BoxFuture, DynStore, STATE_CHOICE, SelectedStore, StoreBackend, StoreChoice, StoreOpener,
};
pub use stack::{DeclarationMatch, Declared, Handle, ProjectRef, Scope, Stack};
pub use state::{
    Applied, Close, Entry, Generation, History, KEYRING_NAME, KeyringSummary, LocalFileStore, Lock,
    MOVED_NAME, MemoryStore, OUTPUTS_NAME, Op, Removal, ResourceState, STATE_FORMAT, StateStore,
    Status, StoreError,
};
pub use style::{ColorChoice, Role, Styles};
