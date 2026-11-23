//! Parity integration test for `schemas/sesslint.bundle.v1` (82 vectors).

use evidence::bundle_schema::{
    validate_json, BundleSchemaError, BUNDLE_SCHEMA_JSON, CANONICAL_JSON_SEAM,
};
use evidence::seal::sha256_bytes;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

const SCHEMA_CORPUS_REL: &str = "../../parity/schemas/sesslint.bundle.v1";

const EXPECTED_PIN: &str = "02694d537104659df66cdd084354739f3cccc440";
const EXPECTED_SCHEMA_SHA256: &str =
    "7fdf8e61f8b787844c7c142029b290b924481baecbda3204ff79425a99738df9";
const EXPECTED_VECTORS_SHA256: &str =
    "94b52928649f646210e1a5d2478831593c84fc36c2815f612067284720df7e04";
const EXPECTED_VECTOR_COUNT: usize = 82;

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

fn string_list(value: &Value, ctx: &str) -> Vec<String> {
    as_array(value, ctx)
        .iter()
        .map(|item| as_str(item, ctx).to_owned())
        .collect()
}

fn object_keys(value: &Value, ctx: &str) -> Vec<String> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("{ctx} must be object, got {value}"))
        .keys()
        .cloned()
        .collect()
}

fn child<'a>(schema: &'a Value, name: &str) -> &'a Value {
    field(field(schema, "properties"), name)
}

fn assert_schema_facts(expected: &Value) {
    let schema = parse_json(BUNDLE_SCHEMA_JSON, "BUNDLE_SCHEMA_JSON");
    assert_eq!(
        as_str(field(&schema, "$schema"), "$schema"),
        as_str(field(expected, "draft"), "draft")
    );
    assert_eq!(
        as_str(field(&schema, "$id"), "$id"),
        as_str(field(expected, "id"), "id")
    );
    assert_eq!(
        as_str(field(&schema, "type"), "type"),
        as_str(field(expected, "root_type"), "root_type")
    );
    assert_eq!(
        as_bool(
            field(&schema, "additionalProperties"),
            "additionalProperties"
        ),
        as_bool(
            field(expected, "additional_properties"),
            "additional_properties"
        )
    );

    let required = string_list(field(&schema, "required"), "schema.required");
    let props = object_keys(field(&schema, "properties"), "schema.properties");
    let mut expected_props = string_list(field(expected, "properties"), "expected.properties");
    expected_props.sort_unstable();
    assert_eq!(
        required,
        string_list(field(expected, "required"), "expected.required")
    );
    assert_eq!(props, expected_props);
    assert!(required.iter().all(|name| props.contains(name)));

    assert_eq!(
        as_str(
            field(child(&schema, "bundle_version"), "const"),
            "bundle_version.const"
        ),
        as_str(
            field(expected, "bundle_version_const"),
            "bundle_version_const"
        )
    );
    assert_eq!(
        as_str(
            field(expected, "emitter_bundle_version"),
            "emitter_bundle_version"
        ),
        as_str(
            field(expected, "bundle_version_const"),
            "bundle_version_const"
        )
    );
    let mut emitter = string_list(field(expected, "emitter_keys"), "emitter_keys");
    emitter.sort_unstable();
    assert_eq!(emitter, props);

    let source = child(&schema, "source");
    assert_eq!(
        string_list(field(source, "required"), "source.required"),
        string_list(field(expected, "source_required"), "source_required")
    );
    assert_eq!(
        as_str(
            field(child(source, "sha256"), "pattern"),
            "source.sha256.pattern"
        ),
        as_str(field(expected, "sha256_pattern"), "sha256_pattern")
    );
    assert_eq!(
        as_i64(
            field(child(source, "size"), "minimum"),
            "source.size.minimum"
        ),
        as_i64(field(expected, "size_minimum"), "size_minimum")
    );

    let created = child(&schema, "created_by");
    assert_eq!(
        string_list(field(created, "required"), "created_by.required"),
        string_list(
            field(expected, "created_by_required"),
            "created_by_required"
        )
    );
    assert_eq!(
        as_str(
            field(child(created, "tool"), "const"),
            "created_by.tool.const"
        ),
        as_str(field(expected, "tool_const"), "tool_const")
    );
    assert_eq!(
        as_str(
            field(
                field(child(created, "adapters"), "additionalProperties"),
                "type"
            ),
            "created_by.adapters.additionalProperties.type"
        ),
        as_str(field(expected, "adapter_value_type"), "adapter_value_type")
    );

    let detection = child(&schema, "detection");
    assert_eq!(
        string_list(field(detection, "required"), "detection.required"),
        string_list(field(expected, "detection_required"), "detection_required")
    );
    assert_eq!(
        string_list(
            field(child(detection, "resolved"), "type"),
            "detection.resolved.type"
        ),
        string_list(field(expected, "resolved_type"), "resolved_type")
    );
    assert_eq!(
        as_str(
            field(
                field(child(detection, "confidences"), "additionalProperties"),
                "type"
            ),
            "detection.confidences.additionalProperties.type"
        ),
        as_str(field(expected, "confidence_type"), "confidence_type")
    );

    let report = child(&schema, "report");
    assert_eq!(
        string_list(field(report, "required"), "report.required"),
        string_list(field(expected, "report_required"), "report_required")
    );
    let counts = child(report, "counts");
    assert_eq!(
        string_list(field(counts, "required"), "report.counts.required"),
        string_list(field(expected, "counts_required"), "counts_required")
    );
    assert_eq!(
        as_i64(
            field(child(counts, "total"), "minimum"),
            "report.counts.total.minimum"
        ),
        as_i64(field(expected, "total_minimum"), "total_minimum")
    );
    assert_eq!(
        as_i64(
            field(
                field(child(counts, "by_code"), "additionalProperties"),
                "minimum"
            ),
            "report.counts.by_code.additionalProperties.minimum"
        ),
        as_i64(field(expected, "by_code_minimum"), "by_code_minimum")
    );

    let finding = field(child(report, "findings"), "items");
    assert_eq!(
        string_list(field(finding, "required"), "finding.required"),
        string_list(field(expected, "finding_required"), "finding_required")
    );
    let span = child(finding, "span");
    assert_eq!(
        string_list(field(span, "required"), "span.required"),
        string_list(field(expected, "span_required"), "span_required")
    );
    assert_eq!(
        string_list(field(child(span, "line"), "type"), "span.line.type"),
        string_list(field(expected, "span_line_type"), "span_line_type")
    );
    assert_eq!(
        string_list(field(child(span, "byte"), "type"), "span.byte.type"),
        string_list(field(expected, "span_byte_type"), "span_byte_type")
    );

    let skeleton = child(&schema, "fixture_skeleton");
    assert_eq!(
        string_list(field(skeleton, "required"), "skeleton.required"),
        string_list(field(expected, "skeleton_required"), "skeleton_required")
    );
    assert_eq!(
        as_i64(
            field(child(skeleton, "record_count"), "minimum"),
            "skeleton.record_count.minimum"
        ),
        as_i64(
            field(expected, "record_count_minimum"),
            "record_count_minimum"
        )
    );
    assert_eq!(
        as_i64(
            field(
                field(child(skeleton, "kinds"), "additionalProperties"),
                "minimum"
            ),
            "skeleton.kinds.additionalProperties.minimum"
        ),
        as_i64(field(expected, "kind_count_minimum"), "kind_count_minimum")
    );

    let share = child(&schema, "share_advisory");
    assert_eq!(
        string_list(field(share, "required"), "share_advisory.required"),
        string_list(field(expected, "share_required"), "share_required")
    );
    assert_eq!(
        as_str(
            field(child(share, "kind"), "const"),
            "share_advisory.kind.const"
        ),
        as_str(field(expected, "share_kind_const"), "share_kind_const")
    );
    assert_eq!(
        as_i64(
            field(child(share, "finding_count"), "minimum"),
            "share_advisory.finding_count.minimum"
        ),
        as_i64(
            field(expected, "finding_count_minimum"),
            "finding_count_minimum"
        )
    );
    assert_eq!(
        as_bool(
            field(child(share, "families"), "uniqueItems"),
            "share_advisory.families.uniqueItems"
        ),
        as_bool(
            field(expected, "families_unique_items"),
            "families_unique_items"
        )
    );
}

fn assert_validate_vector(id: &str, construct: &Value, expected: &Value) {
    assert_eq!(
        as_str(field(construct, "fn"), "construct.fn"),
        "validate_json",
        "{id}"
    );
    let document = as_str(field(construct, "document"), "construct.document");
    let mode = as_str(field(expected, "mode"), "expected.mode");
    assert_eq!(
        as_str(field(construct, "mode"), "construct.mode"),
        mode,
        "{id}"
    );
    let result = validate_json(document);
    if mode == "ok" {
        assert_eq!(as_str(field(expected, "keyword"), "keyword"), "", "{id}");
        assert_eq!(as_str(field(expected, "path"), "path"), "", "{id}");
        assert_eq!(as_str(field(expected, "detail"), "detail"), "", "{id}");
        result.unwrap_or_else(|err| panic!("{id} expected ok, got {err}"));
        return;
    }

    assert_eq!(mode, "reject", "{id}");
    let err = result.unwrap_err();
    let BundleSchemaError::Reject {
        keyword,
        path,
        detail,
    } = &err
    else {
        panic!("{id} expected schema reject, got {err}");
    };
    assert_eq!(
        *keyword,
        as_str(field(expected, "keyword"), "expected.keyword"),
        "{id}"
    );
    assert_eq!(
        path.as_str(),
        as_str(field(expected, "path"), "expected.path"),
        "{id}"
    );
    assert_eq!(
        detail.as_str(),
        as_str(field(expected, "detail"), "expected.detail"),
        "{id}"
    );
}

#[test]
fn bundle_schema_parity_vectors() {
    let manifest_text = read_text("manifest.json");
    let manifest = parse_json(&manifest_text, "manifest.json");
    assert_eq!(
        as_str(field(&manifest, "python_commit"), "manifest.python_commit"),
        EXPECTED_PIN
    );
    assert_eq!(
        as_str(field(&manifest, "module"), "manifest.module"),
        "sesslint.bundle"
    );
    assert_eq!(
        as_str(field(&manifest, "schema_file"), "manifest.schema_file"),
        "schemas/sesslint.bundle.v1.json"
    );
    assert_eq!(
        as_str(field(&manifest, "schema_sha256"), "manifest.schema_sha256"),
        EXPECTED_SCHEMA_SHA256
    );
    assert_eq!(
        sha256_bytes(BUNDLE_SCHEMA_JSON.as_bytes()),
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
        6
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
    assert!(
        as_array(field(&root, "known_parity_gaps"), "known_parity_gaps")
            .iter()
            .any(|item| as_str(item, "gap").contains(CANONICAL_JSON_SEAM))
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
            "validate" => assert_validate_vector(id, construct, expected),
            other => panic!("unexpected vector construct type {other} in {id}"),
        }
    }
}
