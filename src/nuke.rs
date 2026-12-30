//! `nuke`: delete what a stage made, without its program. Candidates come from each provider's
//! [`list`](crate::Provider::list) (markers and name shapes) and from the stage's state.

use std::collections::BTreeMap;
use std::fmt;

use futures_util::{StreamExt as _, stream};
use serde_json::Value as Json;

use crate::StageAddress;
use crate::plan::Action;
use crate::resource::{Adopt, Cx, DiscoveryScope, Evidence, Observed, Owner, Preflight, Providers};
use crate::state::{Removal, ResourceState};
use crate::style::{Role, Styles};

/// How [`Session::plan_nuke`](crate::Session::plan_nuke) plans.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NukeOptions {
    /// Delete what a non-empty bucket holds, so the bucket can go too (`--empty-buckets`).
    pub empty_buckets: bool,
}

/// What a nuke found for a stage: what it deletes and what it keeps, in the order it deletes.
/// Made by [`Session::plan_nuke`](crate::Session::plan_nuke) and carried out by
/// [`Session::nuke`](crate::Session::nuke).
#[derive(Debug)]
pub struct Nuke {
    pub(crate) stage: StageAddress,
    /// Rows the stage's state held when planned.
    pub(crate) rows: Vec<ResourceState>,
    pub(crate) entries: Vec<Entry>,
    /// Rows nuke removes once every resource that holds them back is deleted: the fqns that
    /// hold each back. A row with none is removed whatever happens.
    pub(crate) removable: BTreeMap<String, Vec<usize>>,
}

/// One resource a nuke found.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Its physical name, else its id.
    pub name: String,
    pub resource_type: String,
    /// How it was matched to the stage.
    pub evidence: Vec<Evidence>,
    /// Why it is kept; `None` when nuke deletes it.
    pub keep: Option<String>,
    /// What else goes with it, shown beside it.
    pub note: Option<String>,
    rank: u8,
    props: Json,
    attrs: Json,
    cx: Cx,
}

impl Nuke {
    pub(crate) fn preflight(
        &self,
        providers: &Providers,
        resolved: bool,
    ) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let mut check = |ty: &str, name: &str, row, listed| match providers.get(ty) {
            Some(provider) => {
                let view =
                    Preflight { operation: Action::Delete, desired: None, row, resolved, listed };
                if let Err(e) = provider.preflight(view, None) {
                    errors.push(format!("{name:?}: {e}"));
                }
            }
            None => errors.push(format!("{name:?}: no provider is registered for {ty}")),
        };
        // Missing resources can still lose their rows. A kept row can still lose a copy.
        let mut deleting = std::collections::BTreeSet::new();
        for entry in self.entries.iter().filter(|e| e.keep.is_none()) {
            if entry.evidence.contains(&Evidence::State) {
                deleting.insert(entry.cx.fqn());
            } else {
                check(&entry.resource_type, &entry.name, None, Some((&entry.props, &entry.attrs)));
            }
        }
        for row in &self.rows {
            if self.removable.contains_key(&row.fqn) || deleting.contains(row.fqn.as_str()) {
                check(&row.resource_type, &row.fqn, Some(row), None);
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }

    /// Everything found, deletes first, in the order they run.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// How many resources [`Session::nuke`](crate::Session::nuke) deletes.
    pub fn deletes(&self) -> usize {
        self.entries.iter().filter(|e| e.keep.is_none()).count()
    }

    /// The listing, then what a dry run says.
    pub fn render(&self, styles: Styles) -> String {
        let mut out = self.render_list(styles);
        if self.entries.is_empty() {
            return out;
        }
        match self.deletes() {
            0 => out.push_str("Nothing to delete.\n"),
            n => out.push_str(&format!(
                "Dry run: nothing was deleted. Run again with --yes to delete {}.\n",
                plural(n, "resource")
            )),
        }
        out
    }

    /// What was found, a line each, in the order nuke deletes.
    pub fn render_list(&self, styles: Styles) -> String {
        if self.entries.is_empty() {
            return format!("Nothing found for {}.\n", self.stage);
        }
        let state = match self.rows.len() {
            0 => "no state".to_owned(),
            n => format!("state: {}", plural(n, "row")),
        };
        let mut out = format!("Nuke for {} ({state}):\n", self.stage);
        let name = self.entries.iter().map(|e| e.name.len()).max().unwrap_or(0);
        let kind = self.entries.iter().map(|e| e.resource_type.len()).max().unwrap_or(0);
        for e in &self.entries {
            let (mark, action, role, why) = match &e.keep {
                None => {
                    let evidence: Vec<String> =
                        e.evidence.iter().map(Evidence::to_string).collect();
                    ("-", "delete", Role::Delete, evidence.join(", "))
                }
                Some(reason) => (" ", "keep  ", Role::Dim, reason.clone()),
            };
            let note = e.note.as_deref().map(|n| format!("  {n}")).unwrap_or_default();
            let line = format!(
                "  {mark} {action}  {:<name$}  {:<kind$}  {why}{note}",
                e.name, e.resource_type
            );
            out.push_str(&styles.paint(role, line.trim_end()));
            out.push('\n');
        }
        out
    }
}

impl fmt::Display for Nuke {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(Styles::new(false)))
    }
}

/// What [`Session::nuke`](crate::Session::nuke) did.
#[derive(Debug, Default)]
pub struct NukeReport {
    /// The names of what it deleted, in order.
    pub deleted: Vec<String>,
    /// What it could not delete, with why.
    pub failed: Vec<(String, String)>,
    /// The rows it removed.
    pub removed: Vec<String>,
}

impl NukeReport {
    pub fn succeeded(&self) -> bool {
        self.failed.is_empty()
    }

    pub fn render(&self, styles: Styles) -> String {
        let mut out = format!(
            "Deleted {} and removed {}.\n",
            plural(self.deleted.len(), "resource"),
            plural(self.removed.len(), "row")
        );
        for (name, error) in &self.failed {
            out.push_str(&styles.paint(Role::Error, format!("Could not delete {name}: {error}")));
            out.push('\n');
        }
        out
    }
}

impl fmt::Display for NukeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(Styles::new(false)))
    }
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 { format!("1 {what}") } else { format!("{n} {what}s") }
}

/// The key two findings of one resource share: its type and its stable attributes, or none if it
/// has no stable attribute to tell it by.
fn identity(providers: &Providers, resource_type: &str, attrs: &Json) -> Option<String> {
    let stable = providers.get(resource_type)?.stable_attrs();
    let values: Vec<Json> = stable.iter().filter_map(|k| attrs.get(*k)).cloned().collect();
    (!values.is_empty()).then(|| format!("{resource_type}\0{}", Json::Array(values)))
}

fn never_deletes(resource_type: &str) -> String {
    format!("nuke never deletes a {resource_type}")
}

/// What a line calls a resource: its `name` attribute, else (found only by a listing) its
/// `id`, else (held in state) its row's id.
fn display_name(attrs: &Json, fqn: Option<&str>) -> String {
    let attr = |key: &str| attrs.get(key).and_then(Json::as_str);
    attr("name").or(fqn).or_else(|| attr("id")).unwrap_or("?").to_owned()
}

/// A resource state says the stage has: one row's current copy or one of its old copies.
struct Held<'r> {
    row: &'r ResourceState,
    instance_id: &'r str,
    props: &'r Json,
    attrs: Option<&'r Json>,
    /// An old copy kept by `retain`: forgotten, never deleted.
    retained: bool,
}

fn held(rows: &[ResourceState]) -> Vec<Held<'_>> {
    rows.iter()
        .flat_map(|row| {
            let current = Held {
                row,
                instance_id: &row.instance_id,
                props: &row.props,
                attrs: row.attrs.as_ref(),
                retained: false,
            };
            let old = row.old.iter().map(move |g| Held {
                row,
                instance_id: &g.instance_id,
                props: &g.props,
                attrs: g.attrs.as_ref(),
                retained: g.retained,
            });
            std::iter::once(current).chain(old)
        })
        .collect()
}

/// Find what `stage` made: listed by every provider, and read for every row of `rows`.
pub(crate) async fn plan(
    providers: &Providers,
    stage: &StageAddress,
    rows: Vec<ResourceState>,
    options: NukeOptions,
    concurrency: usize,
) -> Result<Nuke, Vec<String>> {
    let scope = DiscoveryScope {
        stack: stage.stack_name(),
        stage: stage.stage(),
        empty_buckets: options.empty_buckets,
    };
    let mut errors = Vec::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut by_identity: BTreeMap<String, usize> = BTreeMap::new();

    for (resource_type, provider) in providers.iter() {
        match provider.list(&scope).await {
            Err(e) => errors.push(format!("cannot list {resource_type}: {e}")),
            Ok(listed) => {
                let rank = provider.nuke_rank();
                let never = rank.is_none().then(|| never_deletes(resource_type));
                for found in listed {
                    let name = display_name(&found.attrs, None);
                    if let Some(key) = identity(providers, resource_type, &found.attrs) {
                        by_identity.insert(key, entries.len());
                    }
                    entries.push(Entry {
                        cx: cx(stage, &name, ""),
                        name,
                        resource_type: resource_type.to_owned(),
                        evidence: vec![found.evidence],
                        keep: never.clone(),
                        note: None,
                        rank: rank.unwrap_or(u8::MAX),
                        props: found.props,
                        attrs: found.attrs,
                    });
                }
            }
        }
    }

    // Read every copy state holds: what is gone needs no delete, and what is there joins the
    // listing's finding of it, if any.
    let held = held(&rows);
    let read = stream::iter(held.iter())
        .map(|h| async move {
            let Some(provider) = providers.get(&h.row.resource_type) else {
                return Err(format!(
                    "{:?}: no provider is registered for {}",
                    h.row.fqn, h.row.resource_type
                ));
            };
            let cx = cx(stage, &h.row.fqn, h.instance_id);
            let observed = provider.read(&cx, h.props, h.attrs).await;
            observed.map_err(|e| format!("cannot read {:?}: {e}", h.row.fqn))
        })
        .buffered(concurrency.max(1))
        .collect::<Vec<_>>()
        .await;

    let mut removable: BTreeMap<String, Vec<usize>> = rows
        .iter()
        .filter(|r| r.removal == Removal::Destroy)
        .map(|r| (r.fqn.clone(), Vec::new()))
        .collect();
    for (h, observed) in held.iter().zip(read) {
        let (attrs, owner) = match observed {
            Err(e) => {
                errors.push(e);
                continue;
            }
            Ok(Observed::Gone) => continue,
            Ok(Observed::Found { attrs, owner }) => (attrs, owner),
        };
        let provider = providers.get(&h.row.resource_type);
        let rank = provider.and_then(|p| p.nuke_rank());
        // What is kept for the row's sake keeps the row too. A type nuke never deletes is
        // only forgotten: the stage stops claiming it. A read by a recorded id answers `Ours`,
        // so `Unmarked` means something with no markers was found by name, not by a recorded
        // id: like a claim, nuke does not take it as the stage's.
        let keep = match (&owner, h.row.removal, h.retained) {
            (Owner::Other(_) | Owner::Unmarked, ..) => Some(format!("not this stage's: {owner}")),
            (_, Removal::Protect, _) => Some("state: protected".to_owned()),
            (_, Removal::Retain, _) | (.., true) => Some("state: retained".to_owned()),
            _ => None,
        };
        let never = rank.is_none().then(|| never_deletes(&h.row.resource_type));
        let key = identity(providers, &h.row.resource_type, &attrs);
        let index = match key.as_ref().and_then(|k| by_identity.get(k)) {
            Some(&index) => index,
            None => {
                entries.push(Entry {
                    name: String::new(),
                    resource_type: h.row.resource_type.clone(),
                    evidence: Vec::new(),
                    keep: None,
                    note: None,
                    rank: rank.unwrap_or(u8::MAX),
                    props: Json::Null,
                    attrs: Json::Null,
                    cx: cx(stage, &h.row.fqn, h.instance_id),
                });
                if let Some(key) = key {
                    by_identity.insert(key, entries.len() - 1);
                }
                entries.len() - 1
            }
        };
        let Some(entry) = entries.get_mut(index) else { continue };
        // State knows the copy best: its name, props, context, and whether it is kept.
        entry.name = display_name(&attrs, Some(&h.row.fqn));
        entry.evidence.push(Evidence::State);
        entry.props = h.props.clone();
        entry.attrs = attrs;
        entry.cx = cx(stage, &h.row.fqn, h.instance_id);
        if keep.is_some() {
            entry.keep = keep;
        } else if never.is_some() {
            entry.keep = never;
            continue;
        }
        if h.retained {
            continue;
        }
        match (entry.keep.is_some(), removable.get_mut(&h.row.fqn)) {
            (true, _) => {
                removable.remove(&h.row.fqn);
            }
            (false, Some(waits)) => waits.push(index),
            (false, None) => {}
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Ask each provider how to delete what it is not told to keep.
    let nuking = stream::iter(entries.iter().enumerate().filter(|(_, e)| e.keep.is_none()))
        .map(|(index, e)| {
            let scope = &scope;
            async move {
                let Some(provider) = providers.get(&e.resource_type) else {
                    return (
                        index,
                        Err(format!("no provider is registered for {}", e.resource_type)),
                    );
                };
                let nuking = provider.nuking(scope, &e.props, &e.attrs).await;
                (index, nuking.map_err(|err| format!("cannot prepare {}: {err}", e.name)))
            }
        })
        .buffered(concurrency.max(1))
        .collect::<Vec<_>>()
        .await;
    for (index, nuking) in nuking {
        match (nuking, entries.get_mut(index)) {
            (Err(e), _) => errors.push(e),
            (Ok(n), Some(entry)) => {
                entry.props = n.props;
                entry.note = n.note;
                if let Some(why) = n.keep {
                    entry.keep = Some(why);
                    // A resource kept holds its row back.
                    removable.retain(|_, waits| !waits.contains(&index));
                }
            }
            (Ok(_), None) => {}
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Deletes first, by rank then name; then what is kept, the same way. Row references follow
    // the entries to their new places.
    let mut indexed: Vec<(usize, Entry)> = entries.into_iter().enumerate().collect();
    indexed.sort_by_cached_key(|(_, e)| (e.keep.is_some(), e.rank, e.name.clone()));
    let mut moved = vec![0; indexed.len()];
    for (to, (from, _)) in indexed.iter().enumerate() {
        if let Some(slot) = moved.get_mut(*from) {
            *slot = to;
        }
    }
    for waits in removable.values_mut() {
        for index in waits.iter_mut() {
            *index = moved.get(*index).copied().unwrap_or(*index);
        }
    }
    let mut entries: Vec<Entry> = indexed.into_iter().map(|(_, e)| e).collect();
    for e in &mut entries {
        e.evidence.sort();
        e.evidence.dedup();
    }
    let nuke = Nuke { stage: stage.clone(), rows, entries, removable };
    nuke.preflight(providers, false)?;
    Ok(nuke)
}

/// The context for one found resource: a row's copy, or (`fqn` its name) one only listed.
fn cx(stage: &StageAddress, fqn: &str, instance_id: &str) -> Cx {
    Cx {
        stack: stage.stack_name().to_owned(),
        stage: stage.stage().to_owned(),
        fqn: fqn.to_owned(),
        instance_id: instance_id.to_owned(),
        fresh: false,
        adopt: Adopt::No,
    }
}

/// Delete each entry of `nuke` that is not kept, in order, through its provider; collect what
/// failed. Returns the indexes deleted.
pub(crate) async fn delete(
    providers: &Providers,
    nuke: &Nuke,
    report: &mut NukeReport,
) -> Vec<usize> {
    let mut deleted = Vec::new();
    for (index, entry) in nuke.entries.iter().enumerate() {
        if entry.keep.is_some() {
            continue;
        }
        let Some(provider) = providers.get(&entry.resource_type) else {
            let error = format!("no provider is registered for {}", entry.resource_type);
            report.failed.push((entry.name.clone(), error));
            continue;
        };
        let attrs = (!entry.attrs.is_null()).then_some(&entry.attrs);
        match provider.delete(&entry.cx, &entry.props, attrs).await {
            Ok(()) => {
                report.deleted.push(entry.name.clone());
                deleted.push(index);
            }
            Err(e) => report.failed.push((entry.name.clone(), e)),
        }
    }
    deleted
}
