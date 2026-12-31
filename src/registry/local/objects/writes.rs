use super::*;
use crate::{dispatch::ResourceIndexPlan, identity::ResourceId, registry::local::tests::Root};

fn key(i: usize) -> ResourceId {
    format!("{i:032x}").parse().unwrap()
}

#[test]
fn changed_path_and_replay_write_only_new_objects() {
    let root = Root::new();
    let stage = "00000000000000000000000000000005".parse().unwrap();
    let frames: Vec<_> = (1usize..=10_000).map(usize::to_be_bytes).collect();
    let batch: Vec<_> =
        frames.iter().enumerate().map(|(i, frame)| (key(i + 1), Some(frame.as_slice()))).collect();
    let seed = ResourceIndexPlan::build(None, &batch, |_| panic!()).unwrap();
    assert_eq!(seed.versions.len(), 10_000);
    assert_eq!(seed.pages.len(), 41);
    let files = directory(&root.0, stage);
    let mut head = seed.root;
    let mut live = std::collections::BTreeSet::new();
    for (bytes, expected) in [(b"new frame".as_slice(), 3), (b"new frame", 0)] {
        let mut reads = 0;
        let plan = ResourceIndexPlan::build(head.as_deref(), &[(key(5000), Some(bytes))], |id| {
            reads += 1;
            Ok(seed.pages.get(id).cloned().unwrap_or_else(|| fs::read(files.join(id)).unwrap()))
        })
        .unwrap();
        assert_eq!(reads, 2);
        assert_eq!(plan.versions.len(), usize::from(expected > 0));
        assert_eq!(plan.pages.len(), expected - plan.versions.len());
        assert_eq!(plan.root == head, expected == 0);
        head = plan.root;
        let mut uploads = Objects::default();
        for (id, data) in plan
            .pages
            .iter()
            .map(|(k, v)| (k, v.as_slice()))
            .chain(plan.versions.iter().map(|(k, v)| (k, *v)))
        {
            uploads.insert(id.clone(), transport::encode(data).unwrap(), Vec::new());
        }
        let changes =
            prepare_sets(&root.0, std::iter::once((stage, &uploads)), |_, id| live.contains(id))
                .unwrap();
        let added = fs::read_dir(&files)
            .unwrap()
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .filter(|id| !live.contains(id))
            .collect::<Vec<_>>();
        assert_eq!(added.len(), expected);
        assert_eq!(changes.is_some(), expected > 0);
        if changes.is_some() {
            fs::remove_file(root.0.join(JOURNAL)).unwrap();
        }
        live.extend(added);
        println!(
            "10,000 keys: {reads} page reads, {} frame and {} index writes",
            plan.versions.len(),
            plan.pages.len()
        );
    }
}
