//! Parity integration test for `schemas/sesslint.seal-ledger.v1` (18 vectors).

use evidence::seal::sha256_bytes;
use evidence::seal_ledger_schema::{
    emit_entry, validate_json, EmitInput, CODE_MINIMUM, CODE_NAME_PATTERN, DRAFT, EMIT_FIELD_ORDER,
    GENESIS, HEX64_PATTERN, PREV_SHA256_PATTERN, PROPERTIES, REQUIRED, SCHEMA_CONST,
    SCHEMA_DOCUMENT_ID, SEALED_AT_PATTERN, SEQ_MINIMUM, TEXT_MIN_LENGTH, TOOLS,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

const SCHEMA_CORPUS_REL: &str = "../../parity/schemas/sesslint.seal-ledger.v1";

const EXPECTED_PIN: &str = "02694d537104659df66cdd084354739f3cccc440";
const EXPECTED_SCHEMA_SHA256: &str =
    "30acd9dafb53e66867ae08bdcce92ecd867eff4ba6265c99af94e902503e805b";
const EXPECTED_VECTORS_SHA256: &str =
    "fde86e8499c99ebdb93b59c81fe38ce393225820e5debca282514a77778432ae";
const EXPECTED_VECTOR_COUNT: usize = 18;

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(SCHEMA_CORPUS_REL)
}

fn read_text(name: &str) -> String {
    let bytes = fs::read(corpus_dir().join(name))
        .unwrap_or_else(|err| panic!("failed reading {name}: {err}"));
    let text = String::from_utf8(bytes).unwrap_or_else(|err| panic!("{name} is not utf-8: {err}"));
    assert!(!text.contains('\r'), "{name} must use LF line endings");
    assert!(text.ends_with('\n'), "{name} must end with LF");
    text
}

fn parse_json(text: &str, name: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|err| panic!("failed parsing {name}: {err}"))
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("missing field {key}"))
}

fn as_str<'a>(value: &'a Value, ctx: &str) -> &'a str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{ctx} must be string, got {value}"))
}

fn opt_str<'a>(value: &'a Value, ctx: &str) -> Option<&'a str> {
    if value.is_null() {
        None
    } else {
        Some(as_str(value, ctx))
    }
}

fn as_bool(value: &Value, ctx: &str) -> bool {
    value
        .as_bool()
        .unwrap_or_else(|| panic!("{ctx} must be bool, got {value}"))
}

fn as_i64(value: &Value, ctx: &str) -> i64 {
    value
        .as_i64()
        .unwrap_or_else(|| panic!("{ctx} must be i64, got {value}"))
}

fn as_array<'a>(value: &'a Value, ctx: &str) -> &'a [Value] {
    value
        .as_array()
        .unwrap_or_else(|| panic!("{ctx} must be array, got {value}"))
}

fn string_list<'a>(value: &'a Value, ctx: &str) -> Vec<&'a str> {
    as_array(value, ctx)
        .iter()
        .map(|item| as_str(item, ctx))
        .collect()
}

fn assert_schema_facts(expected: &Value) {
    assert_eq!(as_str(field(expected, "draft"), "draft"), DRAFT);
    assert_eq!(as_str(field(expected, "id"), "id"), SCHEMA_DOCUMENT_ID);
    assert_eq!(as_str(field(expected, "root_type"), "root_type"), "object");
    assert!(!as_bool(
        field(expected, "additional_properties"),
        "additional_properties"
    ));
    assert_eq!(
        string_list(field(expected, "required"), "required"),
        REQUIRED
    );
    assert_eq!(
        string_list(field(expected, "properties"), "properties"),
        PROPERTIES
    );
    assert_eq!(
        as_str(field(expected, "schema_const"), "schema_const"),
        SCHEMA_CONST
    );
    assert_eq!(
        as_str(field(expected, "seal_schema_id"), "seal_schema_id"),
        SCHEMA_CONST
    );
    assert_eq!(as_str(field(expected, "genesis"), "genesis"), GENESIS);
    assert_eq!(
        string_list(field(expected, "tool_enum"), "tool_enum"),
        TOOLS
    );
    assert_eq!(
        as_i64(field(expected, "seq_minimum"), "seq_minimum"),
        SEQ_MINIMUM
    );
    assert_eq!(as_str(field(expected, "seq_type"), "seq_type"), "integer");
    assert_eq!(
        as_str(field(expected, "code_name_pattern"), "code_name_pattern"),
        CODE_NAME_PATTERN
    );
    assert_eq!(
        as_i64(field(expected, "code_minimum"), "code_minimum"),
        CODE_MINIMUM
    );
    assert_eq!(
        as_str(field(expected, "code_value_type"), "code_value_type"),
        "integer"
    );
    assert_eq!(
        as_i64(field(expected, "path_min_length"), "path_min_length"),
        i64::try_from(TEXT_MIN_LENGTH).expect("TEXT_MIN_LENGTH fits i64")
    );
    assert_eq!(
        as_i64(field(expected, "verdict_min_length"), "verdict_min_length"),
        i64::try_from(TEXT_MIN_LENGTH).expect("TEXT_MIN_LENGTH fits i64")
    );
    let patterns = field(expected, "patterns");
    assert_eq!(
        as_str(field(patterns, "prev_sha256"), "patterns.prev_sha256"),
        PREV_SHA256_PATTERN
    );
    assert_eq!(
        as_str(field(patterns, "file_sha256"), "patterns.file_sha256"),
        HEX64_PATTERN
    );
    assert_eq!(
        as_str(field(patterns, "report_sha256"), "patterns.report_sha256"),
        HEX64_PATTERN
    );
    assert_eq!(
        as_str(field(patterns, "sealed_at"), "patterns.sealed_at"),
        SEALED_AT_PATTERN
    );
    assert_eq!(
        as_str(field(patterns, "genesis_of"), "patterns.genesis_of"),
        HEX64_PATTERN
    );
    assert_eq!(
        as_str(field(patterns, "entry_sha256"), "patterns.entry_sha256"),
        HEX64_PATTERN
    );
    assert!(REQUIRED.iter().all(|name| PROPERTIES.contains(name)));
}

fn assert_emit_vector(id: &str, construct: &Value, expected: &Value) {
    let codes: Vec<(&str, i64)> = as_array(field(construct, "codes"), "codes")
        .iter()
        .map(|pair| {
            let items = as_array(pair, "codes pair");
            assert_eq!(items.len(), 2, "{id} code pair len");
            (as_str(&items[0], "code"), as_i64(&items[1], "count"))
        })
        .collect();
    let path = opt_str(field(construct, "path"), "path");
    let genesis_of = opt_str(field(construct, "genesis_of"), "genesis_of");
    let emitted = emit_entry(EmitInput {
        seq: as_i64(field(construct, "seq"), "seq"),
        prev_sha256: as_str(field(construct, "prev_sha256"), "prev_sha256"),
        file_sha256: as_str(field(construct, "file_sha256"), "file_sha256"),
        path,
        tool: as_str(field(construct, "tool"), "tool"),
        verdict: as_str(field(construct, "verdict"), "verdict"),
        codes: &codes,
        report_sha256: as_str(field(construct, "report_sha256"), "report_sha256"),
        genesis_of,
        sealed_at: as_str(field(construct, "sealed_at"), "sealed_at"),
    })
    .unwrap_or_else(|err| panic!("{id} emit failed: {err}"));

    assert_eq!(as_str(field(expected, "mode"), "mode"), "ok", "{id}");
    assert_eq!(
        emitted.entry_sha256,
        as_str(field(expected, "entry_sha256"), "entry_sha256"),
        "{id}"
    );
    assert_eq!(
        emitted.object_bytes,
        as_str(field(expected, "object_utf8"), "object_utf8").as_bytes(),
        "{id}"
    );
    assert_eq!(
        emitted.line_bytes,
        as_str(field(expected, "line_utf8"), "line_utf8").as_bytes(),
        "{id}"
    );
    let present_fields: Vec<&str> = EMIT_FIELD_ORDER
        .into_iter()
        .filter(|name| match *name {
            "path" => path.is_some(),
            "genesis_of" => genesis_of.is_some(),
            _ => true,
        })
        .collect();
    assert_eq!(
        string_list(field(expected, "keys"), "keys"),
        present_fields,
        "{id}"
    );
    assert!(as_bool(
        field(expected, "required_subset_of_entry"),
        "required_subset_of_entry"
    ));
    assert!(as_bool(
        field(expected, "entry_subset_of_properties"),
        "entry_subset_of_properties"
    ));

    let emitted_text =
        std::str::from_utf8(&emitted.object_bytes).unwrap_or_else(|err| panic!("{id}: {err}"));
    validate_json(emitted_text).unwrap_or_else(|err| panic!("{id} re-validate: {err}"));
}

fn assert_validate_vector(id: &str, construct: &Value, expected: &Value) {
    let document = as_str(field(construct, "document"), "document");
    let result = validate_json(document);
    let reason = field(expected, "reason");
    if reason.is_null() {
        assert_eq!(
            as_str(field(expected, "mode"), "expected.mode"),
            "ok",
            "{id}"
        );
        assert_eq!(
            as_str(field(construct, "mode"), "construct.mode"),
            "ok",
            "{id}"
        );
        result.unwrap_or_else(|err| panic!("{id} expected ok, got {err}"));
    } else {
        let want_reason = as_str(reason, "expected.reason");
        assert_eq!(
            as_str(field(expected, "mode"), "expected.mode"),
            "reject",
            "{id}"
        );
        assert_eq!(
            as_str(field(construct, "mode"), "construct.mode"),
            "reject",
            "{id}"
        );
        let err = result.unwrap_err();
        assert_eq!(err.message(), want_reason, "{id}");
    }
}

#[test]
fn seal_ledger_schema_parity_vectors() {
    let manifest_text = read_text("manifest.json");
    let manifest = parse_json(&manifest_text, "manifest.json");
    assert_eq!(
        as_str(field(&manifest, "python_commit"), "manifest.python_commit"),
        EXPECTED_PIN
    );
    assert_eq!(
        as_str(field(&manifest, "module"), "manifest.module"),
        "sesslint.seal"
    );
    assert_eq!(
        as_str(field(&manifest, "schema_file"), "manifest.schema_file"),
        "schemas/sesslint.seal-ledger.v1.json"
    );
    assert_eq!(
        as_str(field(&manifest, "schema_sha256"), "manifest.schema_sha256"),
        EXPECTED_SCHEMA_SHA256
    );
    assert_eq!(
        as_str(
            field(&manifest, "vectors_sha256"),
            "manifest.vectors_sha256"
        ),
        EXPECTED_VECTORS_SHA256
    );
    assert_eq!(
        as_i64(field(&manifest, "vector_count"), "manifest.vector_count"),
        i64::try_from(EXPECTED_VECTOR_COUNT).expect("vector count fits i64")
    );

    let provenance_text = read_text("PROVENANCE.json");
    let provenance = parse_json(&provenance_text, "PROVENANCE.json");
    assert!(!as_bool(
        field(&provenance, "contains_real_data"),
        "contains_real_data"
    ));
    assert_eq!(as_str(field(&provenance, "origin"), "origin"), "synthetic");
    assert_eq!(
        as_str(
            field(&provenance, "python_commit"),
            "provenance.python_commit"
        ),
        EXPECTED_PIN
    );

    let coverage_text = read_text("coverage.json");
    let coverage = parse_json(&coverage_text, "coverage.json");
    assert_eq!(
        as_str(field(&coverage, "python_commit"), "coverage.python_commit"),
        EXPECTED_PIN
    );
    assert_eq!(
        as_i64(field(&coverage, "covered_count"), "covered_count"),
        0
    );
    assert_eq!(
        as_i64(
            field(&coverage, "not_applicable_count"),
            "not_applicable_count"
        ),
        1
    );

    let vectors_text = read_text("vectors.json");
    assert_eq!(
        sha256_bytes(vectors_text.as_bytes()),
        EXPECTED_VECTORS_SHA256
    );
    let root = parse_json(&vectors_text, "vectors.json");
    assert_eq!(
        as_str(field(&root, "python_commit"), "vectors.python_commit"),
        EXPECTED_PIN
    );
    assert_eq!(
        as_str(field(&root, "schema_sha256"), "vectors.schema_sha256"),
        EXPECTED_SCHEMA_SHA256
    );

    let vectors = as_array(field(&root, "vectors"), "vectors");
    assert_eq!(vectors.len(), EXPECTED_VECTOR_COUNT);

    let mut seen_ids = BTreeSet::new();
    for item in vectors {
        let id = as_str(field(item, "id"), "vector.id");
        assert!(seen_ids.insert(id.to_owned()), "duplicate vector id {id}");
        let construct = field(item, "construct");
        let expected = field(item, "expected");
        match as_str(field(construct, "type"), "construct.type") {
            "schema_facts" => assert_schema_facts(expected),
            "emit" => assert_emit_vector(id, construct, expected),
            "validate" => assert_validate_vector(id, construct, expected),
            other => panic!("unexpected vector construct type {other} in {id}"),
        }
    }
}
