use gesta_iac::{
    capacity::{Bounds, Error, IndexBounds, Reservation, quote_index},
    record::MAX_COUNTER,
};
use serde_json::{Value, from_value, json, to_value};

fn case(name: &str) -> Value {
    include_str!("fixtures/m32-1/v9/capacity.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["case"] == name)
        .unwrap()
}

fn charge() -> (Bounds, u64, Reservation) {
    let mut row = case("reserve-exact");
    let input = &mut row["input"];
    let mut bounds = input["bounds"].take();
    let overhead = bounds.as_object_mut().unwrap().remove("stage_overhead").unwrap();
    (
        from_value(bounds).unwrap(),
        overhead.as_u64().unwrap(),
        from_value(input["request"].take()).unwrap(),
    )
}

#[test]
fn stage_and_registry_charge_separate_totals() {
    let (bounds, overhead, request) = charge();
    let quote = bounds.quote(request.id, overhead).unwrap();
    assert_eq!(quote, request);
    assert_eq!(to_value(quote).unwrap(), case("reserve-exact")["expect"]["ok"]);
    assert!(from_value::<Bounds>(case("reserve-exact")["input"]["bounds"].take()).is_err());
}

#[test]
fn totals_must_fit_protocol_counters_even_when_they_fit_u64() {
    let (bounds, overhead, request) = charge();
    let remaining = MAX_COUNTER - request.stage_bytes + overhead;
    assert_eq!(bounds.quote(request.id, remaining).unwrap().stage_bytes, MAX_COUNTER);
    assert_eq!(bounds.quote(request.id, remaining + 1), Err(Error::Overflow));
    assert_eq!(bounds.quote(request.id, u64::MAX), Err(Error::InvalidCounter));

    let mut index = bounds.index;
    index.cache += MAX_COUNTER - request.index_bytes;
    assert_eq!(index.total(), Ok(MAX_COUNTER));
    index.cache += 1;
    assert_eq!(Bounds { index, ..bounds }.quote(request.id, overhead), Err(Error::Overflow));
    index.cache = MAX_COUNTER + 1;
    assert_eq!(index.total(), Err(Error::InvalidCounter));
}

#[test]
fn excess_bytes_cannot_cover_a_short_component() {
    let required = charge().0.index;
    assert_eq!(required.covers(required), Ok(()));
    let mut spare = required;
    spare.cache += 1;
    spare.shadow += 1;
    assert_eq!(spare.covers(required), Ok(()));
    for short in [
        IndexBounds { cache: required.cache - 1, ..spare },
        IndexBounds { shadow: required.shadow - 1, ..spare },
        IndexBounds { frontier: required.frontier - 1, ..spare },
        IndexBounds { receipts: required.receipts - 1, ..spare },
        IndexBounds { overhead: required.overhead - 1, ..spare },
    ] {
        assert_eq!(short.covers(required), Err(Error::Underquoted));
    }
}

#[test]
fn measured_leaf_charges_the_page_and_the_entries_array() {
    let objects: Value =
        serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap();
    let exact = case("index-exact");
    let input = &exact["input"];
    let leaf = &objects[input["delta_root"].as_str().unwrap()];
    let index: IndexBounds = from_value(input["index"].clone()).unwrap();
    let available = input["available"].as_u64().unwrap();
    let expected = exact["expect"]["ok"]["bytes"].as_u64().unwrap();
    assert_eq!(quote_index(leaf, index, available), Ok(expected));
    let short = case("index-one-short")["input"]["available"].as_u64().unwrap();
    assert_eq!(quote_index(leaf, index, short), Err(Error::Capacity));
    for short in [
        IndexBounds { cache: index.cache - 1, shadow: index.shadow + 1, ..index },
        IndexBounds { cache: index.cache + 1, shadow: index.shadow - 1, ..index },
    ] {
        assert_eq!(quote_index(leaf, short, available), Err(Error::Underquoted));
    }
}

#[test]
fn measured_quote_rejects_non_leaf_and_oversized_pages() {
    let index = charge().0.index;
    let branch = json!({"kind": "branch", "children": []});
    assert_eq!(quote_index(&branch, index, MAX_COUNTER), Err(Error::InvalidQuote));
    let wide = json!({"kind": "leaf", "entries": vec![0; 257]});
    let large = json!({"kind": "leaf", "entries": ["x".repeat(65_536)]});
    for page in [wide, large] {
        assert_eq!(quote_index(&page, index, MAX_COUNTER), Err(Error::TooLarge));
    }
}
