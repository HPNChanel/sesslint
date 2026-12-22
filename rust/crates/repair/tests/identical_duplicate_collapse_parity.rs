//! Parity for identical-duplicate-collapse against pinned Python vectors.
//!
//! Expected values are the pin's results. No whole pinned test is covered.
//! A payload fingerprint returns a different error from this crate. Fixture
//! output, a planner result, and an affected region stay uncovered.

use model::events::{
    EventField, EventMapping, EventValue, DETERMINISM_CANONICAL_JSON_BYTES_UNAVAILABLE,
};
use repair::planner::{plan, PlanPolicy, PlanProfile, SourceHashEvent};
use repair::recipes_conservative::{
    affected_region_identical_duplicate_collapse, apply_identical_duplicate_collapse,
    recipe_identical_duplicate_collapse, ConservativeError, IndexValue, ParamMap, RecipeStep,
};
use repair::registry::CallableId;
use std::fmt;
use std::path::{Path, PathBuf};

const VECTORS_NAME: &str = "vectors.json";
const PIN: &str = "02694d537104659df66cdd084354739f3cccc440";
const PY_SHA: &str = "06c439a569ceb6aebad8bf4afa0c65a3a28c78819e14ecf1df66df11c73620c0";
const EXPECTED_VECTOR_COUNT: usize = 16;
const EXPECTED_COVERED: usize = 0;
const EXPECTED_NOT_APPLICABLE: usize = 35;
const EXPECTED_VECTORS_SHA256: &str =
    "c67f2966a5edb57dd91436212264a77743ca91f89fba126d2dd33bff43054b9b";
const TEST_FILE: &str = "tests/repair/test_recipes_conservative.py";
const FIXTURE_TEST: &str =
    "tests/repair/test_recipes_conservative.py::test_identical_duplicate_collapse_fixture";
const SECOND_TEST: &str = "tests/repair/test_recipes_conservative.py::test_duplicate_collapse_second_index_resolves_and_collapses";
const REWRITE_TEST: &str = "tests/repair/test_recipes_conservative.py::test_duplicate_collapse_rewrites_child_parent_pointers";
const MULTISET_TEST: &str =
    "tests/repair/test_recipes_conservative.py::test_no_synthetic_success_multiset_proof";
const BOUNDARY_TEST: &str = "tests/repair/test_recipes_conservative.py::test_duplicate_collapse_refusal_checkpoint_or_boundary";
const MIXED_TEST: &str =
    "tests/repair/test_recipes_conservative.py::test_duplicate_collapse_refusal_mixed_kinds";
const REGISTER_TEST: &str =
    "tests/repair/test_recipes_conservative.py::test_conservative_recipes_registration_and_handles";
const GAP_FIXTURE: &str = "GAP-identical-duplicate-collapse-fixture";
const GAP_FINGERPRINT: &str = "GAP-identical-duplicate-collapse-fingerprint";
const GAP_PAYLOAD: &str = "GAP-identical-duplicate-collapse-payload-test";
const SEAM_REGION: &str = "sesslint.policy.abstention.AffectedRegion is not available";
const SEAM_DETERMINISM: &str = "sesslint.determinism.canonical_json_bytes is not available";
const FIXTURE_NOTE: &str = "GAP-identical-duplicate-collapse-fixture: fixture apply carries payload content excluded from content-free vectors; canonical_json_bytes runs directly.";
const SECOND_NOTE: &str = "GAP-identical-duplicate-collapse-fixture: second-index collapse test carries payload content excluded from content-free JSON; no output bytes are stored.";
const REWRITE_NOTE: &str = "GAP-identical-duplicate-collapse-fixture: child-pointer rewrite test carries payload content excluded from content-free JSON; no output bytes are stored.";
const MULTISET_NOTE: &str = "GAP-identical-duplicate-collapse-fixture: one fixture inside a multi-assert sweep with payload content; no fixture diff is stored.";
const BOUNDARY_NOTE: &str = "GAP-identical-duplicate-collapse-payload-test blocks the boundary refusal. The events carry a payload. This set does not store payload content. A payload-free boundary refusal is not this test.";
const MIXED_NOTE: &str = "GAP-identical-duplicate-collapse-payload-test blocks the kind mismatch. The events carry a payload. This set does not store payload content. A payload-free kind mismatch is not this test.";
const REGISTER_NOTE: &str = "one recipe inside a registration sweep is not the whole test. different function from apply_identical_duplicate_collapse.";
const DIFFERENT_NOTE: &str = "different function from apply_identical_duplicate_collapse";
const COVERED: [(&str, &str); 0] = [];
const EXTRA_REFUSALS: [&str; 13] = [
    "collapse_refusal_needs_two",
    "collapse_refusal_one_event",
    "collapse_refusal_index_out_of_bounds",
    "collapse_refusal_negative_index",
    "collapse_refusal_param_skips_non_int",
    "collapse_refusal_fingerprints_differ",
    "collapse_refusal_missing_kind",
    "collapse_refusal_no_eligible_pair",
    "collapse_refusal_note_kind_mismatch",
    "collapse_refusal_scan_skips_boundary",
    "collapse_refusal_boundary_compaction",
    "collapse_refusal_boundary_checkpoint",
    "collapse_refusal_kind_mismatch",
];

#[derive(Debug, Clone)]
struct VectorCase {
    id: String,
    construct: Vec<(String, JsonValue)>,
    expected: Vec<(String, JsonValue)>,
}

fn parity_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../parity/recipes/identical-duplicate-collapse")
}

fn read_lf(path: &Path) -> String {
    let raw = std::fs::read(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    assert!(!raw.contains(&b'\r'), "{} contains CR", path.display());
    let text =
        String::from_utf8(raw).unwrap_or_else(|err| panic!("utf-8 {}: {err}", path.display()));
    assert!(
        !text.contains(SEAM_REGION),
        "{} stores the region seam",
        path.display()
    );
    assert!(
        !text.contains(SEAM_DETERMINISM),
        "{} stores the determinism seam",
        path.display()
    );
    assert!(
        !text.contains("sesslint-wt"),
        "{} stores a worktree path",
        path.display()
    );
    assert!(
        !text.contains("FOR_WORK"),
        "{} stores a checkout path",
        path.display()
    );
    assert!(
        !text.contains("\"payload\""),
        "{} stores a payload field",
        path.display()
    );
    assert!(
        !text.contains("\"t\": \"bool\""),
        "{} stores a tagged bool",
        path.display()
    );
    assert!(
        !contains_sbp(&text),
        "{} stores an sbp hash",
        path.display()
    );
    text
}

fn contains_sbp(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find("sbp_") {
        let at = start + rel + 4;
        if bytes[at..].len() >= 40
            && bytes[at..at + 40]
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return true;
        }
        start = at;
    }
    false
}

#[test]
fn identical_duplicate_collapse_parity_vectors() {
    let dir = parity_dir();
    let vectors_raw = read_lf(&dir.join(VECTORS_NAME));
    let digest = sha256_hex(vectors_raw.as_bytes());
    assert_eq!(digest, EXPECTED_VECTORS_SHA256, "vectors.json sha256");
    assert!(!vectors_raw.contains("GAP-identical-duplicate-collapse-affected-region"));
    assert!(vectors_raw.contains(GAP_FIXTURE));
    assert!(vectors_raw.contains(GAP_FINGERPRINT));
    assert!(vectors_raw.contains(GAP_PAYLOAD));
    let cases = parse_cases(&vectors_raw).unwrap_or_else(|err| panic!("parse vectors: {err}"));
    assert_eq!(cases.len(), EXPECTED_VECTOR_COUNT);
    let mut entire = 0_usize;
    for case in &cases {
        assert_case(case);
        if bool_field(&case.construct, "entire_test").expect("entire_test") {
            entire += 1;
            assert!(
                COVERED.iter().any(|(_, vector_id)| *vector_id == case.id),
                "{} is not a whole pinned test",
                case.id
            );
        }
    }
    assert_eq!(entire, EXPECTED_COVERED);
    assert_eq!(COVERED.len(), EXPECTED_COVERED);
    assert_manifest(&read_lf(&dir.join("manifest.json")), &digest);
    assert_provenance(&read_lf(&dir.join("PROVENANCE.json")));
}

#[test]
fn identical_duplicate_collapse_coverage_names_the_gaps() {
    let dir = parity_dir();
    let cases = parse_cases(&read_lf(&dir.join(VECTORS_NAME)))
        .unwrap_or_else(|err| panic!("parse vectors: {err}"));
    let raw = read_lf(&dir.join("coverage.json"));
    let (value, rest) =
        parse_value(raw.trim_start()).unwrap_or_else(|err| panic!("coverage: {err}"));
    assert!(rest.trim().is_empty(), "coverage trailing");
    let obj = as_object(&value, "coverage").expect("coverage object");
    assert_eq!(string_field(obj, "python_commit").expect("pin"), PIN);
    assert_eq!(
        string_field(obj, "test_file").expect("test_file"),
        TEST_FILE
    );
    assert_eq!(
        usize_field(obj, "covered_count").expect("covered_count"),
        EXPECTED_COVERED
    );
    assert_eq!(
        usize_field(obj, "not_applicable_count").expect("not_applicable_count"),
        EXPECTED_NOT_APPLICABLE
    );
    let rows = array_field(obj, "rows").expect("rows");
    assert_eq!(rows.len(), EXPECTED_COVERED + EXPECTED_NOT_APPLICABLE);
    let mut covered = 0_usize;
    for row in rows {
        let row = as_object(row, "row").expect("row");
        let status = string_field(row, "status").expect("status");
        let test = string_field(row, "test").expect("test");
        assert_eq!(string_field(row, "column").expect("column"), "column_0");
        assert!(
            !test.contains("test_region_functions_totality_fuzz"),
            "{test}"
        );
        if status == "covered" {
            covered += 1;
            let vector_id = string_field(row, "vector_id").expect("vector_id");
            assert!(
                COVERED
                    .iter()
                    .any(|(name, ident)| *name == test && *ident == vector_id),
                "{test}"
            );
            assert_eq!(string_field(row, "note").expect("note"), "");
        } else {
            assert_eq!(status, "not_applicable", "{test}");
            assert!(
                matches!(field_ref(row, "vector_id"), JsonValue::Null),
                "{test}"
            );
            let note = string_field(row, "note").expect("note");
            assert!(!note.is_empty(), "{test}");
            assert!(!note.contains(SEAM_REGION), "{test}");
            assert!(!note.contains(SEAM_DETERMINISM), "{test}");
            let expected = match test.as_str() {
                FIXTURE_TEST => FIXTURE_NOTE,
                SECOND_TEST => SECOND_NOTE,
                REWRITE_TEST => REWRITE_NOTE,
                MULTISET_TEST => MULTISET_NOTE,
                BOUNDARY_TEST => BOUNDARY_NOTE,
                MIXED_TEST => MIXED_NOTE,
                REGISTER_TEST => REGISTER_NOTE,
                _ => DIFFERENT_NOTE,
            };
            assert_eq!(note, expected, "{test}");
            if test == FIXTURE_TEST
                || test == MULTISET_TEST
                || test == SECOND_TEST
                || test == REWRITE_TEST
            {
                assert!(note.contains(GAP_FIXTURE), "{test}");
            }
            if test == BOUNDARY_TEST || test == MIXED_TEST {
                assert!(note.contains(GAP_PAYLOAD), "{test}");
                assert!(note.contains("payload"), "{test}");
                assert!(note.contains("not this test"), "{test}");
            }
        }
    }
    assert_eq!(covered, EXPECTED_COVERED);
    for ident in EXTRA_REFUSALS {
        let case = cases.iter().find(|item| item.id == ident).expect(ident);
        assert!(!bool_field(&case.construct, "entire_test").expect("entire"));
        assert_eq!(
            string_field(&case.construct, "fn").expect("fn"),
            "apply_identical_duplicate_collapse"
        );
    }
    let recipe = cases
        .iter()
        .find(|item| item.id == "recipe_identical_duplicate_collapse")
        .expect("recipe");
    assert!(!bool_field(&recipe.construct, "entire_test").expect("entire"));
    let checkpoint = cases
        .iter()
        .find(|item| item.id == "collapse_refusal_boundary_checkpoint")
        .expect("checkpoint");
    let checkpoint_message = string_field(&checkpoint.expected, "message").expect("message");
    assert!(checkpoint_message.contains("cannot collapse boundary kind 'checkpoint'"));
    let mixed = cases
        .iter()
        .find(|item| item.id == "collapse_refusal_kind_mismatch")
        .expect("mixed");
    let mixed_message = string_field(&mixed.expected, "message").expect("message");
    assert!(mixed_message.contains("kind mismatch between 'tool_call' and 'tool_result'"));
}

#[test]
fn identical_duplicate_collapse_region_and_plan_execute_cleanly() {
    let step = RecipeStep {
        target_index: IndexValue::None,
        params: ParamMap::Mapping(EventMapping::new(Vec::new())),
    };
    let empty_region = affected_region_identical_duplicate_collapse(&step, &[]);
    assert!(empty_region.unproven());
    assert!(empty_region.indices().is_empty());

    let mapping = EventMapping::new(vec![
        ("id".to_owned(), EventField::Str("evt-synthetic".to_owned())),
        ("kind".to_owned(), EventField::Str("message".to_owned())),
    ]);
    let planned = plan(
        &[],
        &[SourceHashEvent::Mapping(mapping)],
        &PlanProfile::str_value("neutral"),
        None,
        &PlanPolicy::str_value("conservative"),
        false,
        None,
    )
    .expect("plan succeeds");
    assert_eq!(planned.fingerprint().len(), 64);
    assert!(planned.steps().is_empty());
    assert!(planned.blocked().is_empty());
}

#[test]
fn identical_duplicate_collapse_bool_target_scans() {
    let cases = parse_cases(&read_lf(&parity_dir().join(VECTORS_NAME)))
        .unwrap_or_else(|err| panic!("parse vectors: {err}"));
    let scanned = cases
        .iter()
        .find(|case| case.id == "collapse_refusal_no_eligible_pair")
        .expect("scan");
    let indexed = cases
        .iter()
        .find(|case| case.id == "collapse_refusal_note_kind_mismatch")
        .expect("indexed");
    let scan_message = string_field(&scanned.expected, "message").expect("scan message");
    let index_message = string_field(&indexed.expected, "message").expect("index message");
    assert_ne!(scan_message, index_message);
    let events = decode_events(array_field(&scanned.construct, "events").expect("events"));
    let as_bool = RecipeStep {
        target_index: IndexValue::Bool(true),
        params: ParamMap::Mapping(EventMapping::new(Vec::new())),
    };
    let got = apply_identical_duplicate_collapse(&events, &as_bool);
    let err = match got {
        Ok(_) => panic!("bool target returned Ok"),
        Err(err) => err,
    };
    assert!(matches!(err, ConservativeError::Precondition(_)), "{err}");
    assert_eq!(err.to_string(), scan_message);
    assert_ne!(err.to_string(), index_message);
    let from_param = RecipeStep {
        target_index: IndexValue::None,
        params: ParamMap::Mapping(EventMapping::new(vec![
            ("at_index".to_owned(), EventField::Bool(true)),
            ("index".to_owned(), EventField::Int(0)),
        ])),
    };
    let got = apply_identical_duplicate_collapse(&events, &from_param);
    let err = match got {
        Ok(_) => panic!("bool param returned Ok"),
        Err(err) => err,
    };
    assert!(matches!(err, ConservativeError::Precondition(_)), "{err}");
    assert_eq!(err.to_string(), index_message);
}

#[test]
fn identical_duplicate_collapse_payload_fingerprint_is_not_claimed() {
    let cases = parse_cases(&read_lf(&parity_dir().join(VECTORS_NAME)))
        .unwrap_or_else(|err| panic!("parse vectors: {err}"));
    let differ = cases
        .iter()
        .find(|case| case.id == "collapse_refusal_fingerprints_differ")
        .expect("differ vector");
    let message = string_field(&differ.expected, "message").expect("message");
    assert!(message.contains("fingerprints differ"));
    assert!(!bool_field(&differ.construct, "entire_test").expect("entire"));
    let events = vec![
        payload_event("evt-seam-kept", "note", 0, 1),
        payload_event("evt-seam-drop", "note", 1, 2),
    ];
    let step = RecipeStep {
        target_index: IndexValue::Int(0),
        params: ParamMap::Mapping(EventMapping::new(Vec::new())),
    };
    let got = apply_identical_duplicate_collapse(&events, &step);
    let err = match got {
        Ok(_) => panic!("different payloads collapsed"),
        Err(err) => err,
    };
    assert!(matches!(err, ConservativeError::Precondition(_)), "{err}");
    assert_eq!(err.to_string(), message);
    assert_ne!(
        err.to_string(),
        DETERMINISM_CANONICAL_JSON_BYTES_UNAVAILABLE
    );
    let raw = read_lf(&parity_dir().join(VECTORS_NAME));
    assert!(raw.contains(GAP_FINGERPRINT));
    assert!(!raw.contains(SEAM_DETERMINISM));
    assert!(!raw.contains("evt-seam-kept"));
}

#[test]
fn identical_duplicate_collapse_payload_kind_check_is_not_coverage() {
    let dir = parity_dir();
    let cases = parse_cases(&read_lf(&dir.join(VECTORS_NAME)))
        .unwrap_or_else(|err| panic!("parse vectors: {err}"));
    assert_payload_still_refuses(
        &cases,
        "collapse_refusal_boundary_checkpoint",
        BOUNDARY_TEST,
    );
    assert_payload_still_refuses(&cases, "collapse_refusal_kind_mismatch", MIXED_TEST);
}

fn assert_payload_still_refuses(cases: &[VectorCase], vector_id: &str, test_name: &str) {
    let case = cases
        .iter()
        .find(|item| item.id == vector_id)
        .expect(vector_id);
    assert!(!bool_field(&case.construct, "entire_test").expect("entire"));
    let message = string_field(&case.expected, "message").expect("message");
    let events = decode_events(array_field(&case.construct, "events").expect("events"))
        .iter()
        .map(with_payload)
        .collect::<Vec<_>>();
    let step = decode_step(object_field(&case.construct, "step").expect("step"));
    let got = apply_identical_duplicate_collapse(&events, &step);
    let err = match got {
        Ok(_) => panic!("{vector_id} payload apply returned Ok"),
        Err(err) => err,
    };
    assert!(matches!(err, ConservativeError::Precondition(_)), "{err}");
    assert_eq!(err.to_string(), message);
    let raw = read_lf(&parity_dir().join("coverage.json"));
    let (value, rest) = parse_value(raw.trim_start()).expect("coverage");
    assert!(rest.trim().is_empty());
    let rows = array_field(as_object(&value, "coverage").expect("coverage"), "rows").expect("rows");
    let row = rows
        .iter()
        .map(|item| as_object(item, "row").expect("row"))
        .find(|row| string_field(row, "test").expect("test") == test_name)
        .expect(test_name);
    assert_eq!(
        string_field(row, "status").expect("status"),
        "not_applicable"
    );
    assert!(matches!(field_ref(row, "vector_id"), JsonValue::Null));
}

fn with_payload(event: &EventValue) -> EventValue {
    let EventValue::Mapping(mapping) = event else {
        panic!("event must be a map");
    };
    let mut copied = mapping.clone();
    copied.push(
        "payload",
        EventField::Mapping(EventMapping::new(vec![(
            "n".to_owned(),
            EventField::Int(1),
        )])),
    );
    EventValue::Mapping(copied)
}

fn payload_event(id: &str, kind: &str, seq: i64, marker: i64) -> EventValue {
    event_map(&[
        ("id", EventField::Str(id.to_owned())),
        ("kind", EventField::Str(kind.to_owned())),
        ("seq", EventField::Int(seq)),
        (
            "payload",
            EventField::Mapping(EventMapping::new(vec![(
                "n".to_owned(),
                EventField::Int(marker),
            )])),
        ),
    ])
}

fn event_map(fields: &[(&str, EventField)]) -> EventValue {
    EventValue::Mapping(EventMapping::new(
        fields
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect(),
    ))
}

fn assert_case(case: &VectorCase) {
    let kind =
        string_field(&case.construct, "type").unwrap_or_else(|err| panic!("{}: {err}", case.id));
    match kind.as_str() {
        "recipe_constant" => assert_recipe(case),
        "apply_refusal" => assert_refusal(case),
        "affected_region" => assert_affected_region(case),
        "planner_smoke" => assert_planner_smoke(case),
        other => panic!("unsupported construct {other} in {}", case.id),
    }
}

fn assert_affected_region(case: &VectorCase) {
    assert_eq!(
        string_field(&case.expected, "mode").expect("mode"),
        "region"
    );
    let events = decode_events(array_field(&case.construct, "events").expect("events"));
    let target = usize_field(&case.construct, "target_index").expect("target_index") as i64;
    let step = RecipeStep {
        target_index: IndexValue::Int(target),
        params: ParamMap::Mapping(EventMapping::new(vec![(
            "pair_indexes".to_owned(),
            EventField::List(vec![EventField::Int(0), EventField::Int(1)]),
        )])),
    };
    let got = affected_region_identical_duplicate_collapse(&step, &events);
    assert_eq!(
        got.unproven(),
        bool_field(&case.expected, "unproven").expect("unproven")
    );
    let want_indices: Vec<i64> = array_field(&case.expected, "indices")
        .expect("indices")
        .iter()
        .map(|v| match v {
            JsonValue::Number(n) => n.parse::<i64>().expect("idx"),
            other => panic!("unexpected index {other:?}"),
        })
        .collect();
    assert_eq!(
        got.indices().iter().copied().collect::<Vec<_>>(),
        want_indices
    );
    assert_eq!(
        got.ids().iter().cloned().collect::<Vec<_>>(),
        string_array(&case.expected, "ids").expect("ids")
    );
    let want_ranges = array_field(&case.expected, "ranges")
        .expect("ranges")
        .iter()
        .map(|r| {
            let JsonValue::Array(pair) = r else {
                panic!("range pair");
            };
            let JsonValue::Number(a) = &pair[0] else {
                panic!("range start");
            };
            let JsonValue::Number(b) = &pair[1] else {
                panic!("range end");
            };
            (a.parse::<i64>().expect("a"), b.parse::<i64>().expect("b"))
        })
        .collect::<Vec<_>>();
    assert_eq!(got.ranges().to_vec(), want_ranges);
}

fn assert_planner_smoke(case: &VectorCase) {
    assert_eq!(string_field(&case.expected, "mode").expect("mode"), "plan");
    let mapping = EventMapping::new(vec![
        ("id".to_owned(), EventField::Str("evt-synthetic".to_owned())),
        ("kind".to_owned(), EventField::Str("message".to_owned())),
    ]);
    let planned = plan(
        &[],
        &[SourceHashEvent::Mapping(mapping)],
        &PlanProfile::str_value("neutral"),
        None,
        &PlanPolicy::str_value("conservative"),
        false,
        None,
    )
    .expect("plan succeeds");
    assert_eq!(
        planned.source_hash(),
        string_field(&case.expected, "source_hash").expect("source_hash")
    );
    assert_eq!(
        planned.fingerprint(),
        string_field(&case.expected, "fingerprint").expect("fingerprint")
    );
    assert_eq!(
        planned.steps().len(),
        usize_field(&case.expected, "step_count").expect("step_count")
    );
    assert_eq!(
        planned.blocked().len(),
        usize_field(&case.expected, "blocked_count").expect("blocked_count")
    );
}

fn assert_recipe(case: &VectorCase) {
    assert_eq!(case.id, "recipe_identical_duplicate_collapse");
    assert!(!bool_field(&case.construct, "entire_test").expect("entire_test"));
    let recipe =
        recipe_identical_duplicate_collapse().unwrap_or_else(|err| panic!("{}: {err}", case.id));
    let expected = &case.expected;
    assert_eq!(string_field(expected, "mode").expect("mode"), "recipe");
    assert_eq!(recipe.name(), string_field(expected, "name").expect("name"));
    let handles = string_array(expected, "handles").expect("handles");
    assert_eq!(recipe.handles(), handles.as_slice(), "{}", case.id);
    let preconditions = string_array(expected, "preconditions").expect("preconditions");
    assert_eq!(
        recipe.preconditions(),
        preconditions.as_slice(),
        "{}",
        case.id
    );
    assert_eq!(
        recipe.lossy(),
        bool_field(expected, "lossy").expect("lossy")
    );
    assert_eq!(
        recipe.salvage_only(),
        bool_field(expected, "salvage_only").expect("salvage_only")
    );
    assert_eq!(
        recipe.min_policy(),
        string_field(expected, "min_policy").expect("min_policy")
    );
    assert_eq!(
        recipe.version(),
        string_field(expected, "version").expect("version")
    );
    assert_eq!(
        recipe.excludes_execution_dependence(),
        bool_field(expected, "excludes_execution_dependence").expect("excludes")
    );
    assert_eq!(
        recipe.apply().is_some(),
        bool_field(expected, "apply_present").expect("apply_present")
    );
    assert!(bool_field(expected, "affected_region_present").expect("region"));
    assert_eq!(
        recipe.apply(),
        Some(CallableId::from_fn(apply_identical_duplicate_collapse))
    );
    assert_eq!(
        recipe.affected_region(),
        Some(CallableId::from_fn(
            affected_region_identical_duplicate_collapse
        ))
    );
}

fn assert_refusal(case: &VectorCase) {
    assert_eq!(
        string_field(&case.construct, "fn").expect("fn"),
        "apply_identical_duplicate_collapse"
    );
    assert_eq!(
        string_field(&case.expected, "mode").expect("mode"),
        "refusal"
    );
    assert_eq!(
        string_field(&case.expected, "error_type").expect("error_type"),
        "PreconditionFailed"
    );
    let message = string_field(&case.expected, "message").expect("message");
    assert!(!message.contains(SEAM_REGION), "{message}");
    assert!(!message.contains(SEAM_DETERMINISM), "{message}");
    assert!(!message.contains("payload"), "{message}");
    let events = decode_events(array_field(&case.construct, "events").expect("events"));
    let step = decode_step(object_field(&case.construct, "step").expect("step"));
    let applied = apply_identical_duplicate_collapse(&events, &step);
    let err = match applied {
        Ok(_) => panic!("proof failed and returned Ok: {message}"),
        Err(err) => err,
    };
    assert!(matches!(err, ConservativeError::Precondition(_)), "{err}");
    assert_eq!(err.to_string(), message);
}

fn assert_manifest(raw: &str, digest: &str) {
    let (value, rest) =
        parse_value(raw.trim_start()).unwrap_or_else(|err| panic!("manifest: {err}"));
    assert!(rest.trim().is_empty(), "manifest trailing");
    let obj = as_object(&value, "manifest").expect("manifest object");
    assert_eq!(
        usize_field(obj, "vector_count").expect("vector_count"),
        EXPECTED_VECTOR_COUNT
    );
    assert_eq!(
        string_field(obj, "vectors_sha256").expect("vectors_sha256"),
        digest
    );
    assert_eq!(
        string_field(obj, "generator").expect("generator"),
        "rust/parity/recipes/identical-duplicate-collapse/generate"
    );
    assert_eq!(string_field(obj, "python_commit").expect("pin"), PIN);
    assert_eq!(
        string_field(obj, "recipes_conservative_py_sha256").expect("py sha"),
        PY_SHA
    );
    assert_gap_list(obj);
}

fn assert_provenance(raw: &str) {
    let (value, rest) =
        parse_value(raw.trim_start()).unwrap_or_else(|err| panic!("provenance: {err}"));
    assert!(rest.trim().is_empty(), "provenance trailing");
    let obj = as_object(&value, "provenance").expect("provenance object");
    assert!(!bool_field(obj, "contains_real_data").expect("contains_real_data"));
    assert_eq!(string_field(obj, "origin").expect("origin"), "synthetic");
    assert_eq!(string_field(obj, "python_commit").expect("pin"), PIN);
    assert_gap_list(obj);
}

fn assert_gap_list(obj: &[(String, JsonValue)]) {
    let gaps = array_field(obj, "known_parity_gaps").expect("known_parity_gaps");
    let mut saw_fixture = false;
    let mut saw_fingerprint = false;
    let mut saw_payload = false;
    for gap in gaps {
        let JsonValue::Str(text) = gap else {
            panic!("gap must be a string");
        };
        assert!(!text.contains(SEAM_REGION), "{text}");
        assert!(!text.contains(SEAM_DETERMINISM), "{text}");
        saw_fixture |= text.contains(GAP_FIXTURE);
        saw_fingerprint |= text.contains(GAP_FINGERPRINT);
        saw_payload |= text.contains(GAP_PAYLOAD);
    }
    assert!(saw_fixture && saw_fingerprint && saw_payload);
}

fn decode_events(items: &[JsonValue]) -> Vec<EventValue> {
    items
        .iter()
        .map(|item| {
            let EventField::Mapping(mapping) = decode_field(item).expect("event map") else {
                panic!("event must be a map");
            };
            assert!(
                mapping.get("payload").is_none(),
                "session payload in a vector"
            );
            EventValue::Mapping(mapping)
        })
        .collect()
}

fn decode_step(step: &[(String, JsonValue)]) -> RecipeStep {
    RecipeStep {
        target_index: decode_index(field_ref(step, "target_index")),
        params: decode_params(field_ref(step, "params")),
    }
}

fn decode_index(value: &JsonValue) -> IndexValue {
    let obj = as_object(value, "target_index").expect("target_index");
    match string_field(obj, "t").expect("index tag").as_str() {
        "null" => IndexValue::None,
        "int" => IndexValue::Int(int_field(obj, "v").expect("index int")),
        "bool" => panic!("bool is not an int"),
        other => panic!("index tag {other} is not an int"),
    }
}

fn decode_params(value: &JsonValue) -> ParamMap {
    match decode_field(value).expect("params") {
        EventField::Mapping(mapping) => ParamMap::Mapping(mapping),
        EventField::Bool(_) => panic!("bool is not an int"),
        _ => ParamMap::NotMapping,
    }
}

fn decode_field(value: &JsonValue) -> Result<EventField, ParseError> {
    let obj = as_object(value, "field")?;
    match string_field(obj, "t")?.as_str() {
        "null" => Ok(EventField::Null),
        "bool" => Err(ParseError {
            message: "bool is not an int".into(),
        }),
        "int" => Ok(EventField::Int(int_field(obj, "v")?)),
        "str" => Ok(EventField::Str(string_field(obj, "v")?)),
        "map" => {
            let pairs = decode_entries(array_field(obj, "entries")?)?;
            Ok(EventField::Mapping(EventMapping::new(pairs)))
        }
        "list" => {
            let mut items = Vec::new();
            for item in array_field(obj, "items")? {
                items.push(decode_field(item)?);
            }
            Ok(EventField::List(items))
        }
        other => Err(ParseError {
            message: format!("unknown tag {other}"),
        }),
    }
}

fn decode_entries(entries: &[JsonValue]) -> Result<Vec<(String, EventField)>, ParseError> {
    let mut out = Vec::new();
    for row in entries {
        let JsonValue::Array(pair) = row else {
            return Err(ParseError {
                message: "entry pair must be an array".into(),
            });
        };
        if pair.len() != 2 {
            return Err(ParseError {
                message: "entry pair length".into(),
            });
        }
        let JsonValue::Str(key) = &pair[0] else {
            return Err(ParseError {
                message: "entry key must be a string".into(),
            });
        };
        out.push((key.clone(), decode_field(&pair[1])?));
    }
    Ok(out)
}

fn parse_cases(input: &str) -> Result<Vec<VectorCase>, ParseError> {
    let (value, rest) = parse_value(input.trim_start())?;
    if !rest.trim().is_empty() {
        return Err(ParseError {
            message: "trailing JSON".into(),
        });
    }
    let root = as_object(&value, "root")?;
    assert_eq!(string_field(root, "python_commit")?, PIN);
    assert_eq!(
        string_field(root, "recipe")?,
        "identical-duplicate-collapse"
    );
    assert_eq!(
        string_field(root, "recipes_conservative_py_sha256")?,
        PY_SHA
    );
    let items = array_field(root, "vectors")?;
    let mut cases = Vec::new();
    for item in items {
        let obj = as_object(item, "vector")?;
        cases.push(VectorCase {
            id: string_field(obj, "id")?,
            construct: object_field(obj, "construct")?.to_vec(),
            expected: object_field(obj, "expected")?.to_vec(),
        });
    }
    assert_gap_list(root);
    Ok(cases)
}

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Str(String),
    Number(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

#[derive(Debug)]
struct ParseError {
    message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

fn as_object<'a>(value: &'a JsonValue, ctx: &str) -> Result<&'a [(String, JsonValue)], ParseError> {
    match value {
        JsonValue::Object(obj) => Ok(obj),
        _ => Err(ParseError {
            message: format!("{ctx} must be an object"),
        }),
    }
}

fn field_ref<'a>(obj: &'a [(String, JsonValue)], key: &str) -> &'a JsonValue {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, value)) => value,
        None => panic!("missing {key}"),
    }
}

fn object_field<'a>(
    obj: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a [(String, JsonValue)], ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, value)) => as_object(value, key),
        None => Err(ParseError {
            message: format!("missing key {key}"),
        }),
    }
}

fn array_field<'a>(
    obj: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a [JsonValue], ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, JsonValue::Array(items))) => Ok(items.as_slice()),
        Some(_) => Err(ParseError {
            message: format!("{key} must be an array"),
        }),
        None => Err(ParseError {
            message: format!("missing key {key}"),
        }),
    }
}

fn string_field(obj: &[(String, JsonValue)], key: &str) -> Result<String, ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, JsonValue::Str(text))) => Ok(text.clone()),
        _ => Err(ParseError {
            message: format!("{key} must be a string"),
        }),
    }
}

fn string_array(obj: &[(String, JsonValue)], key: &str) -> Result<Vec<String>, ParseError> {
    let items = array_field(obj, key)?;
    items
        .iter()
        .map(|item| match item {
            JsonValue::Str(text) => Ok(text.clone()),
            JsonValue::Bool(_) | JsonValue::Number(_) => Err(ParseError {
                message: format!("{key} bool is not a string"),
            }),
            _ => Err(ParseError {
                message: format!("{key} entries must be strings"),
            }),
        })
        .collect()
}

fn bool_field(obj: &[(String, JsonValue)], key: &str) -> Result<bool, ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, JsonValue::Bool(value))) => Ok(*value),
        Some((_, JsonValue::Number(_))) => Err(ParseError {
            message: format!("{key} bool is not an int"),
        }),
        _ => Err(ParseError {
            message: format!("{key} must be a bool"),
        }),
    }
}

fn int_field(obj: &[(String, JsonValue)], key: &str) -> Result<i64, ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, JsonValue::Bool(_))) => Err(ParseError {
            message: format!("{key} bool is not an int"),
        }),
        Some((_, JsonValue::Number(text))) => text.parse::<i64>().map_err(|_| ParseError {
            message: format!("{key} must be an int"),
        }),
        _ => Err(ParseError {
            message: format!("{key} must be an int"),
        }),
    }
}

fn usize_field(obj: &[(String, JsonValue)], key: &str) -> Result<usize, ParseError> {
    match obj.iter().find(|(name, _)| name == key) {
        Some((_, JsonValue::Bool(_))) => Err(ParseError {
            message: format!("{key} bool is not an int"),
        }),
        Some((_, JsonValue::Number(text))) => text.parse::<usize>().map_err(|_| ParseError {
            message: format!("{key} must be an unsigned integer"),
        }),
        _ => Err(ParseError {
            message: format!("{key} must be a number"),
        }),
    }
}

fn parse_value(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let input = input.trim_start();
    if input.is_empty() {
        return Err(ParseError {
            message: "unexpected end".into(),
        });
    }
    match input.as_bytes()[0] {
        b'n' => parse_literal(input, "null", JsonValue::Null),
        b't' => parse_literal(input, "true", JsonValue::Bool(true)),
        b'f' => parse_literal(input, "false", JsonValue::Bool(false)),
        b'"' => parse_string(input).map(|(text, rest)| (JsonValue::Str(text), rest)),
        b'[' => parse_array(input),
        b'{' => parse_object(input),
        b'0'..=b'9' | b'-' => parse_number(input),
        _ => Err(ParseError {
            message: "invalid JSON value".into(),
        }),
    }
}

fn parse_literal<'a>(
    input: &'a str,
    word: &str,
    value: JsonValue,
) -> Result<(JsonValue, &'a str), ParseError> {
    if let Some(rest) = input.strip_prefix(word) {
        Ok((value, rest))
    } else {
        Err(ParseError {
            message: format!("expected {word}"),
        })
    }
}

fn parse_number(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    if bytes.first() == Some(&b'-') {
        idx = 1;
    }
    let digit_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == digit_start {
        return Err(ParseError {
            message: "invalid number".into(),
        });
    }
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return Err(ParseError {
                message: "invalid number".into(),
            });
        }
    }
    if idx < bytes.len() && (bytes[idx] == b'e' || bytes[idx] == b'E') {
        idx += 1;
        if idx < bytes.len() && (bytes[idx] == b'+' || bytes[idx] == b'-') {
            idx += 1;
        }
        let exp_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == exp_start {
            return Err(ParseError {
                message: "invalid number".into(),
            });
        }
    }
    Ok((JsonValue::Number(input[..idx].to_owned()), &input[idx..]))
}

fn parse_array(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let mut rest = input[1..].trim_start();
    let mut items = Vec::new();
    if let Some(tail) = rest.strip_prefix(']') {
        return Ok((JsonValue::Array(items), tail));
    }
    loop {
        let (item, tail) = parse_value(rest)?;
        items.push(item);
        rest = tail.trim_start();
        if let Some(tail) = rest.strip_prefix(']') {
            return Ok((JsonValue::Array(items), tail));
        }
        if !rest.starts_with(',') {
            return Err(ParseError {
                message: "expected , or ] in array".into(),
            });
        }
        rest = rest[1..].trim_start();
    }
}

fn parse_object(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let mut rest = input[1..].trim_start();
    let mut items = Vec::new();
    if let Some(tail) = rest.strip_prefix('}') {
        return Ok((JsonValue::Object(items), tail));
    }
    loop {
        let (key, tail) = parse_string(rest)?;
        rest = tail.trim_start();
        if !rest.starts_with(':') {
            return Err(ParseError {
                message: "expected : in object".into(),
            });
        }
        rest = rest[1..].trim_start();
        let (value, tail) = parse_value(rest)?;
        items.push((key, value));
        rest = tail.trim_start();
        if let Some(tail) = rest.strip_prefix('}') {
            return Ok((JsonValue::Object(items), tail));
        }
        if !rest.starts_with(',') {
            return Err(ParseError {
                message: "expected , or } in object".into(),
            });
        }
        rest = rest[1..].trim_start();
    }
}

fn parse_string(input: &str) -> Result<(String, &str), ParseError> {
    if !input.starts_with('"') {
        return Err(ParseError {
            message: "expected string".into(),
        });
    }
    let mut out = String::new();
    let mut chars = input[1..].char_indices();
    loop {
        let (idx, ch) = chars.next().ok_or_else(|| ParseError {
            message: "unterminated string".into(),
        })?;
        match ch {
            '"' => return Ok((out, &input[idx + 2..])),
            '\\' => {
                let (_, esc) = chars.next().ok_or_else(|| ParseError {
                    message: "bad escape".into(),
                })?;
                match esc {
                    '"' | '\\' | '/' => out.push(esc),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).map(|(_, item)| item).collect();
                        if hex.len() != 4 || !hex.chars().all(|item| item.is_ascii_hexdigit()) {
                            return Err(ParseError {
                                message: "bad unicode escape".into(),
                            });
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| ParseError {
                            message: "bad unicode value".into(),
                        })?;
                        let decoded = char::from_u32(code).ok_or_else(|| ParseError {
                            message: "invalid unicode scalar".into(),
                        })?;
                        out.push(decoded);
                    }
                    _ => {
                        return Err(ParseError {
                            message: "unsupported escape".into(),
                        });
                    }
                }
            }
            _ => out.push(ch),
        }
    }
}

mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + value - 10),
            _ => '?',
        }
    }
}

#[allow(clippy::too_many_lines)]
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0_u32; 64];
        for (idx, word) in chunk.chunks(4).enumerate().take(16) {
            w[idx] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for idx in 16..64 {
            let s0 =
                w[idx - 15].rotate_right(7) ^ w[idx - 15].rotate_right(18) ^ (w[idx - 15] >> 3);
            let s1 = w[idx - 2].rotate_right(17) ^ w[idx - 2].rotate_right(19) ^ (w[idx - 2] >> 10);
            w[idx] = w[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(w[idx - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for idx in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[idx])
                .wrapping_add(w[idx]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0_u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(&sha256(data))
}
