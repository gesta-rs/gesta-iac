//! Drift: what the cloud holds now, against what state recorded after the last deploy.

use std::collections::BTreeSet;
use std::fmt;

use futures_util::StreamExt;
use futures_util::stream;
use serde_json::Value as Json;

use crate::StageAddress;
use crate::resource::{Adopt, Cx, Observed, Owner, Providers};
use crate::state::{ResourceState, Status};
use crate::style::{Role, Styles};

/// What [`Engine::drift`](crate::Engine::drift) found, one entry per row, by id.
#[derive(Clone, Debug, PartialEq)]
pub struct Drift {
    pub stage: StageAddress,
    pub rows: Vec<RowDrift>,
}

/// One row's verdict.
#[derive(Clone, Debug, PartialEq)]
pub struct RowDrift {
    pub fqn: String,
    pub resource_type: String,
    pub verdict: Verdict,
    /// Attribute paths not compared: ones the provider cannot observe
    /// ([`Provider::UNOBSERVED`](crate::Provider::UNOBSERVED)), and ones the stored row has never
    /// recorded (written by an older version, until a deploy rewrites it).
    pub unchecked: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// What the cloud reports equals what state recorded.
    InSync,
    /// It exists, and these attributes differ.
    Drifted(Vec<Difference>),
    /// Nothing is where state says it is.
    Missing,
    /// It is there, but its markers say it is no longer this stage's.
    NotOurs(Owner),
    /// The row is in the middle of an operation, so there is nothing settled to compare. It is
    /// not read.
    Unsettled(Status),
    /// The read failed.
    Failed(String),
}

/// One attribute that differs: its path (`settings.delivery_delay`, `bindings[2].text`), the
/// value state recorded, and the value read.
#[derive(Clone, Debug, PartialEq)]
pub struct Difference {
    pub path: String,
    pub stored: Json,
    pub observed: Json,
}

impl Drift {
    /// 2 if anything drifted, is missing or is not ours; else 1 if a read failed; else 3 if a
    /// row is unsettled; else 0.
    pub fn exit_code(&self) -> u8 {
        let any = |f: &dyn Fn(&Verdict) -> bool| self.rows.iter().any(|r| f(&r.verdict));
        if any(&|v| matches!(v, Verdict::Drifted(_) | Verdict::Missing | Verdict::NotOurs(_))) {
            2
        } else if any(&|v| matches!(v, Verdict::Failed(_))) {
            1
        } else if any(&|v| matches!(v, Verdict::Unsettled(_))) {
            3
        } else {
            0
        }
    }

    /// The report, painted with `styles`. [`Display`](fmt::Display) is the plain render.
    pub fn render(&self, styles: Styles) -> String {
        let label = |v: &Verdict| match v {
            Verdict::InSync => "in sync",
            Verdict::Drifted(_) => "drifted",
            Verdict::Missing => "missing",
            Verdict::NotOurs(_) => "not ours",
            Verdict::Unsettled(_) => "unsettled",
            Verdict::Failed(_) => "failed",
        };
        let role = |v: &Verdict| match v {
            Verdict::InSync => Role::Dim,
            Verdict::Drifted(_) => Role::Update,
            Verdict::Missing | Verdict::NotOurs(_) | Verdict::Failed(_) => Role::Error,
            Verdict::Unsettled(_) => Role::Warning,
        };
        let width = |f: &dyn Fn(&RowDrift) -> usize| self.rows.iter().map(f).max().unwrap_or(0);
        let (vw, fw, tw) = (
            width(&|r| label(&r.verdict).len()),
            width(&|r| r.fqn.len()),
            width(&|r| r.resource_type.len()),
        );
        let mut text =
            format!("{}\n", styles.paint(Role::Heading, format!("Drift for {}:", self.stage)));
        for row in &self.rows {
            let mut details: Vec<String> = match &row.verdict {
                Verdict::InSync | Verdict::Missing => Vec::new(),
                Verdict::Drifted(changes) => changes
                    .iter()
                    .map(|c| format!("{}: {} → {}", c.path, short(&c.stored), short(&c.observed)))
                    .collect(),
                Verdict::NotOurs(owner) => vec![owner.to_string()],
                Verdict::Unsettled(status) => vec![unsettled(*status).to_owned()],
                Verdict::Failed(e) => vec![e.clone()],
            };
            if !row.unchecked.is_empty() {
                details.push(format!("unchecked: {}", row.unchecked.join(", ")));
            }
            let verdict = styles.paint(role(&row.verdict), format!("{:<vw$}", label(&row.verdict)));
            let head = format!("  {verdict}  {:<fw$}  {:<tw$}", row.fqn, row.resource_type);
            let mut details = details.into_iter();
            let line = format!("{head}  {}", details.next().unwrap_or_default());
            text.push_str(line.trim_end());
            text.push('\n');
            for detail in details {
                text.push_str(&format!("  {:vw$}  {:fw$}  {:tw$}  {detail}\n", "", "", ""));
            }
        }
        let count =
            |f: &dyn Fn(&Verdict) -> bool| self.rows.iter().filter(|r| f(&r.verdict)).count();
        let counts = [
            (count(&|v| matches!(v, Verdict::Drifted(_))), "drifted"),
            (count(&|v| *v == Verdict::Missing), "missing"),
            (count(&|v| matches!(v, Verdict::NotOurs(_))), "not ours"),
            (count(&|v| matches!(v, Verdict::Failed(_))), "failed"),
            (count(&|v| matches!(v, Verdict::Unsettled(_))), "unsettled"),
            (count(&|v| *v == Verdict::InSync), "in sync"),
        ];
        let counts: Vec<String> =
            counts.iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {what}")).collect();
        if counts.is_empty() {
            text.push_str("No resources.\n");
            return text;
        }
        text.push_str(&counts.join(", "));
        text.push('.');
        if self.exit_code() == 2 {
            text.push_str(" Repair with deploy --refresh");
            if count(&|v| matches!(v, Verdict::NotOurs(_))) > 0 {
                text.push_str(" (and --adopt to take back what is not ours)");
            }
            text.push('.');
        }
        text.push('\n');
        text
    }
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(Styles::new(false)))
    }
}

/// Why an unsettled row is not read.
fn unsettled(status: Status) -> &'static str {
    match status {
        Status::Creating => "left creating; the next deploy resumes it",
        Status::Updating => "left updating; the next deploy resumes it",
        Status::Replacing => "left replacing; the next deploy resumes it",
        Status::Replaced => "its old copies wait to be deleted by the next deploy",
        Status::Deleting => "left deleting; the next deploy resumes it",
        Status::Created | Status::Updated => "settled",
    }
}

/// A value as compact JSON, cut to 60 characters.
fn short(value: &Json) -> String {
    let text = value.to_string();
    match text.char_indices().nth(60) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
    }
}

/// Whether a row's current copy has settled, so there is something to compare.
pub(crate) fn settled(row: &ResourceState) -> bool {
    matches!(row.status, Status::Created | Status::Updated)
}

/// Compare `stored` attributes with `observed` ones: the paths that differ, and the paths not
/// compared (under `unobserved`, or absent from `stored`). Objects are compared key by key and
/// arrays of equal length element by element; anything else whole.
pub(crate) fn compare(
    stored: &Json,
    observed: &Json,
    unobserved: &[&str],
) -> (Vec<Difference>, Vec<String>) {
    let mut changes = Vec::new();
    let mut unchecked = Vec::new();
    walk(String::new(), stored, observed, unobserved, &mut changes, &mut unchecked);
    (changes, unchecked)
}

fn walk(
    path: String,
    stored: &Json,
    observed: &Json,
    unobserved: &[&str],
    changes: &mut Vec<Difference>,
    unchecked: &mut Vec<String>,
) {
    if unobserved.iter().any(|u| *u == path) {
        unchecked.push(path);
        return;
    }
    let child = |key: &str| if path.is_empty() { key.to_owned() } else { format!("{path}.{key}") };
    match (stored, observed) {
        (Json::Object(s), Json::Object(o)) => {
            let keys: BTreeSet<&String> = s.keys().chain(o.keys()).collect();
            for key in keys {
                match (s.get(key), o.get(key)) {
                    (Some(s), Some(o)) => walk(child(key), s, o, unobserved, changes, unchecked),
                    (Some(s), None) => changes.push(Difference {
                        path: child(key),
                        stored: s.clone(),
                        observed: Json::Null,
                    }),
                    // The row was written before its provider recorded this.
                    (None, Some(_)) => unchecked.push(child(key)),
                    (None, None) => {}
                }
            }
        }
        (Json::Array(s), Json::Array(o)) if s.len() == o.len() && s != o => {
            for (i, (s, o)) in s.iter().zip(o).enumerate() {
                walk(format!("{path}[{i}]"), s, o, unobserved, changes, unchecked);
            }
        }
        _ if stored != observed => {
            changes.push(Difference { path, stored: stored.clone(), observed: observed.clone() })
        }
        _ => {}
    }
}

/// Read every row and judge it, `concurrency` reads at a time.
pub(crate) async fn drift(
    providers: &Providers,
    stage: &StageAddress,
    rows: Vec<ResourceState>,
    concurrency: usize,
) -> Drift {
    let judged = stream::iter(rows)
        .map(|row| async move {
            let (verdict, unchecked) = judge(providers, stage, &row).await;
            RowDrift { fqn: row.fqn, resource_type: row.resource_type, verdict, unchecked }
        })
        .buffered(concurrency.max(1))
        .collect()
        .await;
    Drift { stage: stage.clone(), rows: judged }
}

async fn judge(
    providers: &Providers,
    stage: &StageAddress,
    row: &ResourceState,
) -> (Verdict, Vec<String>) {
    if !settled(row) {
        return (Verdict::Unsettled(row.status), Vec::new());
    }
    let Some(provider) = providers.get(&row.resource_type) else {
        let error = format!("no provider is registered for {}", row.resource_type);
        return (Verdict::Failed(error), Vec::new());
    };
    let Some(stored) = &row.attrs else {
        return (Verdict::Failed("its state has no attributes".into()), Vec::new());
    };
    let cx = read_cx(stage, row);
    match provider.read(&cx, &row.props, Some(stored)).await {
        Err(e) => (Verdict::Failed(e), Vec::new()),
        Ok(Observed::Gone) => (Verdict::Missing, Vec::new()),
        Ok(Observed::Found { owner: Owner::Ours, attrs }) => {
            let (changes, unchecked) = compare(stored, &attrs, provider.unobserved());
            let verdict =
                if changes.is_empty() { Verdict::InSync } else { Verdict::Drifted(changes) };
            (verdict, unchecked)
        }
        Ok(Observed::Found { owner, .. }) => (Verdict::NotOurs(owner), Vec::new()),
    }
}

/// The context for reading a row's current copy.
pub(crate) fn read_cx(stage: &StageAddress, row: &ResourceState) -> Cx {
    Cx {
        stack: stage.stack_name().to_owned(),
        stage: stage.stage().to_owned(),
        fqn: row.fqn.clone(),
        instance_id: row.instance_id.clone(),
        fresh: false,
        adopt: Adopt::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compare_finds_changed_removed_and_unrecorded_paths() {
        let stored = json!({ "id": "q1", "settings": { "delay": 0, "retention": 60 }, "gone": 1 });
        let observed =
            json!({ "id": "q1", "settings": { "delay": 30, "retention": 60 }, "new": true });
        let (changes, unchecked) = compare(&stored, &observed, &[]);
        assert_eq!(
            changes,
            [
                Difference { path: "gone".into(), stored: json!(1), observed: Json::Null },
                Difference { path: "settings.delay".into(), stored: json!(0), observed: json!(30) },
            ]
        );
        assert_eq!(unchecked, ["new"]);
    }

    #[test]
    fn arrays_of_one_length_compare_element_by_element_and_others_whole() {
        let stored = json!({ "b": [{ "n": "A", "t": "x" }, { "n": "B" }], "tags": ["a"] });
        let observed = json!({ "b": [{ "n": "A", "t": "y" }, { "n": "B" }], "tags": ["a", "b"] });
        let (changes, _) = compare(&stored, &observed, &[]);
        let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["b[0].t", "tags"]);
    }

    #[test]
    fn unobserved_paths_are_unchecked_whatever_they_hold() {
        let stored = json!({ "id": "s1", "value_sha256": "aa", "meta": { "hash": 1, "n": 2 } });
        let observed = json!({ "id": "s1", "value_sha256": "bb", "meta": { "hash": 9, "n": 2 } });
        let (changes, unchecked) = compare(&stored, &observed, &["value_sha256", "meta.hash"]);
        assert!(changes.is_empty(), "{changes:?}");
        assert_eq!(unchecked, ["meta.hash", "value_sha256"]);
    }

    #[test]
    fn a_long_value_is_cut_short() {
        let long = Json::String("x".repeat(100));
        assert_eq!(short(&long).chars().count(), 61);
        assert_eq!(short(&json!(5)), "5");
    }
}
