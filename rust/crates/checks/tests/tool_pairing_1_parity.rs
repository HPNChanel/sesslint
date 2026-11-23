//! Module-surface parity for `sesslint.checks.tool_pairing_1` against pinned Python vectors.
//!
//! Exercises pairing checks on silent cases, constants/fingerprint exports, and
//! SL104 multi-result mapping-payload findings.

use checks::context::CheckContext;
use checks::tool_pairing_1::{
    check_dangling, check_multi_results, check_orphans, check_reused, check_sl104,
    check_tool_pairing_1, compute_pairing_fingerprint, ALL, CALL_KINDS, MAX_INDEX_SAMPLE_SIZE,
    MAX_PAIRING_FINDINGS, MAX_PAIRING_SAMPLE_SIZE, RESULT_KINDS,
};
use model::canonical::{Payload, SessionEvent};
use model::events::{EventField, EventMapping, EventValue};
use model::finding::{DictValue, Finding};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

const VECTORS_REL: &str = "../../parity/vectors/checks.tool_pairing_1/vectors.json";
const MANIFEST_REL: &str = "../../parity/vectors/checks.tool_pairing_1/manifest.json";
const EXPECTED_VECTOR_COUNT: usize = 10;

const EXPECTED_SCHEMA: &str = "sesslint.parity-module-vectors/v1";
const EXPECTED_MODULE: &str = "sesslint.checks.tool_pairing_1";
const EXPECTED_PYTHON_COMMIT: &str = "02694d537104659df66cdd084354739f3cccc440";
const EXPECTED_CHECKS_TOOL_PAIRING_1_RS_SHA256: &str =
    "0a4f6f4e486ddb4a6c55e5b3d0c5670ab1afe834f63bf310842c2ffabd1319bb";
const EXPECTED_VECTORS_SHA256: &str =
    "9b1156208b30d966c6a98aeece58e29ae44cec6dceb3f6a2f63b32432ca9aeba";

#[derive(Debug, Clone)]
struct VectorCase {
    id: String,
    construct: Vec<(String, JsonValue)>,
    expected: Vec<(String, JsonValue)>,
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS_REL)
}

fn manifest_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_REL)
}

#[test]
fn tool_pairing_1_module_parity_vectors() {
    let path = vectors_path();
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let normalized = raw.replace("\r\n", "\n");
    assert_eq!(
        sha256_hex(normalized.as_bytes()),
        EXPECTED_VECTORS_SHA256,
        "vectors.json actual SHA-256 must match EXPECTED_VECTORS_SHA256"
    );

    let manifest_raw = std::fs::read_to_string(manifest_path())
        .unwrap_or_else(|err| panic!("read manifest: {err}"));
    let manifest_normalized = manifest_raw.replace("\r\n", "\n");
    let manifest = parse_object_only(&manifest_normalized).expect("parse manifest.json");
    assert_eq!(
        string_field(&manifest, "vectors_sha256").expect("manifest vectors_sha256"),
        EXPECTED_VECTORS_SHA256,
        "vectors_sha256 must match generator output"
    );
    assert_eq!(
        usize_field(&manifest, "vector_count").expect("manifest vector_count"),
        EXPECTED_VECTOR_COUNT,
        "manifest vector_count"
    );

    let doc = parse_document_with_meta(&normalized).expect("parse vectors.json");
    assert_root_meta(&doc.meta);

    assert_eq!(
        doc.cases.len(),
        EXPECTED_VECTOR_COUNT,
        "unexpected vector count"
    );

    for case in &doc.cases {
        assert_case(case);
    }
}

struct ParsedDocument {
    meta: Vec<(String, JsonValue)>,
    cases: Vec<VectorCase>,
}

fn assert_root_meta(meta: &[(String, JsonValue)]) {
    assert_eq!(
        string_field(meta, "schema").expect("schema"),
        EXPECTED_SCHEMA
    );
    assert_eq!(
        string_field(meta, "module").expect("module"),
        EXPECTED_MODULE
    );
    assert_eq!(
        string_field(meta, "python_commit").expect("python_commit"),
        EXPECTED_PYTHON_COMMIT
    );
    assert_eq!(
        string_field(meta, "checks_tool_pairing_1_rs_sha256")
            .expect("checks_tool_pairing_1_rs_sha256"),
        EXPECTED_CHECKS_TOOL_PAIRING_1_RS_SHA256
    );

    let py_all = array_field(meta, "python_all").expect("python_all");
    assert_eq!(py_all.len(), ALL.len(), "python_all length");
    for (idx, item) in py_all.iter().enumerate() {
        let JsonValue::Str(name) = item else {
            panic!("python_all[{idx}] must be string");
        };
        assert_eq!(name.as_str(), ALL[idx], "python_all[{idx}]");
    }

    let gaps = array_field(meta, "known_parity_gaps").expect("known_parity_gaps");
    assert!(
        gaps.iter()
            .all(|item| matches!(item, JsonValue::Str(s) if !s.contains("payload_content_hash") && !s.contains("codex-rollout"))),
        "mapping tool_result and codex-rollout dangling gaps are closed"
    );
    let gap_markers = ["Float and list ids", "Python uses str()"];
    for marker in gap_markers {
        assert!(
            gaps.iter()
                .any(|item| matches!(item, JsonValue::Str(s) if s.contains(marker))),
            "expected known_parity_gaps to mention {marker:?}"
        );
    }
}

fn assert_case(case: &VectorCase) {
    let kind = string_field(&case.construct, "type").expect("construct type");
    match kind.as_str() {
        "tool_pairing_events" => {
            let source_path = string_field(&case.construct, "source_path").expect("source_path");
            let events = decode_event_value_list(&case.construct, "events").expect("events");
            let context = lookup_construct_value(&case.construct, "context")
                .map(|value| build_check_context_from_tagged(value).expect("decode context"));

            macro_rules! len_eq {
                ($key:expr, $got:expr) => {
                    if let Ok(expected) = usize_field(&case.expected, $key) {
                        assert_eq!($got, expected, "{}: {}", case.id, $key);
                    }
                };
            }

            len_eq!(
                "check_orphans_len",
                check_orphans(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_orphans")
                    .len()
            );
            len_eq!(
                "check_dangling_len",
                check_dangling(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_dangling")
                    .len()
            );
            len_eq!(
                "check_reused_len",
                check_reused(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_reused")
                    .len()
            );
            len_eq!(
                "check_multi_results_len",
                check_multi_results(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_multi_results")
                    .len()
            );
            len_eq!(
                "check_sl104_len",
                check_sl104(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_sl104")
                    .len()
            );
            len_eq!(
                "check_tool_pairing_1_len",
                check_tool_pairing_1(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_tool_pairing_1")
                    .len()
            );

            if case.id == "constants_and_all" {
                assert_eq!(
                    i64_field(&case.expected, "MAX_PAIRING_FINDINGS")
                        .expect("MAX_PAIRING_FINDINGS"),
                    MAX_PAIRING_FINDINGS,
                    "{}",
                    case.id
                );
                assert_eq!(
                    i64_field(&case.expected, "MAX_INDEX_SAMPLE_SIZE")
                        .expect("MAX_INDEX_SAMPLE_SIZE"),
                    MAX_INDEX_SAMPLE_SIZE,
                    "{}",
                    case.id
                );
                assert_eq!(
                    i64_field(&case.expected, "MAX_PAIRING_SAMPLE_SIZE")
                        .expect("MAX_PAIRING_SAMPLE_SIZE"),
                    MAX_PAIRING_SAMPLE_SIZE,
                    "{}",
                    case.id
                );
                let call_kinds = array_field(&case.expected, "call_kinds").expect("call_kinds");
                let mut names: Vec<&str> = Vec::new();
                for item in &call_kinds {
                    let JsonValue::Str(name) = item else {
                        panic!("{}: call_kinds must be strings", case.id);
                    };
                    names.push(name.as_str());
                }
                let mut rust_calls: Vec<&str> = CALL_KINDS.to_vec();
                rust_calls.sort_unstable();
                names.sort_unstable();
                assert_eq!(names, rust_calls, "{}", case.id);
                let result_kinds =
                    array_field(&case.expected, "result_kinds").expect("result_kinds");
                let mut rnames: Vec<&str> = Vec::new();
                for item in &result_kinds {
                    let JsonValue::Str(name) = item else {
                        panic!("{}: result_kinds must be strings", case.id);
                    };
                    rnames.push(name.as_str());
                }
                assert_eq!(rnames, RESULT_KINDS, "{}", case.id);
            }
        }
        "pairing_fingerprint" => {
            let code = string_field(&case.construct, "code").expect("code");
            let items_json = array_field(&case.construct, "items").expect("items");
            let mut items = Vec::new();
            for item in &items_json {
                let JsonValue::Str(s) = item else {
                    panic!("{}: fingerprint item must be string", case.id);
                };
                items.push(s.as_str());
            }
            let fp = compute_pairing_fingerprint(&code, items);
            let expected_fp = string_field(&case.expected, "fingerprint").expect("fingerprint");
            assert_eq!(fp, expected_fp, "{}", case.id);
        }
        "tool_pairing_multi_results" => {
            let source_path = string_field(&case.construct, "source_path").expect("source_path");
            let events = decode_event_value_list(&case.construct, "events").expect("events");
            let got = check_multi_results(&events, Some(source_path.as_str()), None, None)
                .expect("check_multi_results");
            let got_sl104 =
                check_sl104(&events, Some(source_path.as_str()), None, None).expect("check_sl104");
            assert_eq!(got, got_sl104, "{}: check_sl104 parity", case.id);
            let got_all = check_tool_pairing_1(&events, Some(source_path.as_str()), None, None)
                .expect("check_tool_pairing_1");
            assert_eq!(got, got_all, "{}: check_tool_pairing_1 parity", case.id);
            let expected_findings =
                array_field(&case.expected, "findings").expect("expected findings");
            assert_eq!(got.len(), expected_findings.len(), "{}: count", case.id);
            for (idx, item) in expected_findings.iter().enumerate() {
                let obj = as_object(item, "expected finding").expect("finding object");
                let f = &got[idx];
                assert_eq!(
                    f.code(),
                    string_field(obj, "code").expect("code"),
                    "{}[{idx}].code",
                    case.id
                );
                assert_eq!(
                    f.severity().as_str(),
                    string_field(obj, "severity").expect("severity"),
                    "{}[{idx}].severity",
                    case.id
                );
                assert_eq!(
                    f.repairability().as_str(),
                    string_field(obj, "repairability").expect("repairability"),
                    "{}[{idx}].repairability",
                    case.id
                );
                assert_eq!(
                    f.fingerprint(),
                    string_field(obj, "fingerprint").expect("fingerprint"),
                    "{}[{idx}].fingerprint",
                    case.id
                );
                assert_eq!(
                    f.message(),
                    string_field(obj, "message").expect("message"),
                    "{}[{idx}].message",
                    case.id
                );
                assert_eq!(
                    f.source().path(),
                    string_field(obj, "source_path").expect("source_path"),
                    "{}[{idx}].source_path",
                    case.id
                );
                let expected_line = lookup_construct_value(obj, "source_line").and_then(|v| {
                    if let JsonValue::Number(n) = v {
                        Some(*n)
                    } else {
                        None
                    }
                });
                assert_eq!(
                    f.source().line(),
                    expected_line,
                    "{}[{idx}].source_line",
                    case.id
                );
                let expected_rec_id = lookup_construct_value(obj, "record_id").and_then(|v| {
                    if let JsonValue::Str(s) = v {
                        Some(s.as_str())
                    } else {
                        None
                    }
                });
                assert_eq!(
                    f.source().record_id(),
                    expected_rec_id,
                    "{}[{idx}].record_id",
                    case.id
                );
                assert_eq!(
                    f.related_ids(),
                    string_array_field(obj, "related_ids")
                        .expect("related_ids")
                        .as_slice(),
                    "{}[{idx}].related_ids",
                    case.id
                );
                assert_eq!(
                    finding_evidence_map(f),
                    evidence_field(obj, "evidence").expect("evidence"),
                    "{}[{idx}].evidence",
                    case.id
                );
            }
        }
        "tool_pairing_dangling" => {
            let source_path = string_field(&case.construct, "source_path").expect("source_path");
            let events = decode_event_value_list(&case.construct, "events").expect("events");
            let context = lookup_construct_value(&case.construct, "context")
                .map(|value| build_check_context_from_tagged(value).expect("decode context"));
            let got = check_dangling(&events, Some(source_path.as_str()), None, context.as_ref())
                .expect("check_dangling");
            let got_all =
                check_tool_pairing_1(&events, Some(source_path.as_str()), None, context.as_ref())
                    .expect("check_tool_pairing_1");
            assert_eq!(got, got_all, "{}: check_tool_pairing_1 parity", case.id);
            let expected_findings =
                array_field(&case.expected, "findings").expect("expected findings");
            assert_eq!(got.len(), expected_findings.len(), "{}: count", case.id);
            for (idx, item) in expected_findings.iter().enumerate() {
                let obj = as_object(item, "expected finding").expect("finding object");
                let f = &got[idx];
                assert_eq!(
                    f.code(),
                    string_field(obj, "code").expect("code"),
                    "{}[{idx}].code",
                    case.id
                );
                assert_eq!(
                    f.severity().as_str(),
                    string_field(obj, "severity").expect("severity"),
                    "{}[{idx}].severity",
                    case.id
                );
                assert_eq!(
                    f.repairability().as_str(),
                    string_field(obj, "repairability").expect("repairability"),
                    "{}[{idx}].repairability",
                    case.id
                );
                assert_eq!(
                    f.fingerprint(),
                    string_field(obj, "fingerprint").expect("fingerprint"),
                    "{}[{idx}].fingerprint",
                    case.id
                );
                assert_eq!(
                    f.message(),
                    string_field(obj, "message").expect("message"),
                    "{}[{idx}].message",
                    case.id
                );
                assert_eq!(
                    f.source().path(),
                    string_field(obj, "source_path").expect("source_path"),
                    "{}[{idx}].source_path",
                    case.id
                );
                let expected_line = lookup_construct_value(obj, "source_line").and_then(|v| {
                    if let JsonValue::Number(n) = v {
                        Some(*n)
                    } else {
                        None
                    }
                });
                assert_eq!(
                    f.source().line(),
                    expected_line,
                    "{}[{idx}].source_line",
                    case.id
                );
                let expected_rec_id = lookup_construct_value(obj, "record_id").and_then(|v| {
                    if let JsonValue::Str(s) = v {
                        Some(s.as_str())
                    } else {
                        None
                    }
                });
                assert_eq!(
                    f.source().record_id(),
                    expected_rec_id,
                    "{}[{idx}].record_id",
                    case.id
                );
                assert_eq!(
                    f.related_ids(),
                    string_array_field(obj, "related_ids")
                        .expect("related_ids")
                        .as_slice(),
                    "{}[{idx}].related_ids",
                    case.id
                );
                assert_eq!(
                    finding_evidence_map(f),
                    evidence_field(obj, "evidence").expect("evidence"),
                    "{}[{idx}].evidence",
                    case.id
                );
            }
        }
        other => panic!("{}: unknown construct type {other}", case.id),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out.push(char::from(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 }));
        out.push(char::from(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 }));
    }
    out
}

fn finding_evidence_map(finding: &Finding) -> Vec<(String, DictValue)> {
    finding
        .to_dict()
        .into_iter()
        .find_map(|(k, v)| match (k, v) {
            ("evidence", DictValue::Map(entries)) => Some(entries),
            _ => None,
        })
        .unwrap_or_default()
}

fn json_to_dict_value(value: &JsonValue) -> Result<DictValue, ParseError> {
    match value {
        JsonValue::Null => Ok(DictValue::None),
        JsonValue::Bool(b) => Ok(DictValue::Bool(*b)),
        JsonValue::Number(n) => Ok(DictValue::Int(*n)),
        JsonValue::Float(f) => Err(ParseError {
            message: format!("unexpected float in finding evidence: {f}"),
        }),
        JsonValue::Str(s) => Ok(DictValue::Str(s.clone())),
        JsonValue::Array(items) => items
            .iter()
            .map(json_to_dict_value)
            .collect::<Result<Vec<_>, _>>()
            .map(DictValue::List),
        JsonValue::Object(entries) => entries
            .iter()
            .map(|(k, v)| Ok((k.clone(), json_to_dict_value(v)?)))
            .collect::<Result<Vec<_>, _>>()
            .map(DictValue::Map),
    }
}

fn string_array_field(obj: &[(String, JsonValue)], key: &str) -> Result<Vec<String>, ParseError> {
    let items = array_field(obj, key)?;
    items
        .iter()
        .map(|item| match item {
            JsonValue::Str(s) => Ok(s.clone()),
            _ => Err(ParseError {
                message: format!("{key} elements must be strings"),
            }),
        })
        .collect()
}

fn evidence_field(
    obj: &[(String, JsonValue)],
    key: &str,
) -> Result<Vec<(String, DictValue)>, ParseError> {
    let value = lookup_construct_value(obj, key).ok_or_else(|| ParseError {
        message: format!("missing field {key}"),
    })?;
    let entries = as_object(value, key)?;
    entries
        .iter()
        .map(|(k, v)| Ok((k.clone(), json_to_dict_value(v)?)))
        .collect()
}

fn lookup_construct_value<'a>(
    construct: &'a [(String, JsonValue)],
    key: &str,
) -> Option<&'a JsonValue> {
    construct.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn build_check_context_from_tagged(value: &JsonValue) -> Result<CheckContext, ParseError> {
    let serde_val = json_tagged_to_serde(value)?;
    let obj = serde_val.as_object().ok_or_else(|| ParseError {
        message: "context must decode to object".into(),
    })?;
    let adapter_id = obj
        .get("adapter_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ParseError {
            message: "adapter_id".into(),
        })?
        .to_owned();
    let adapter_version = obj
        .get("adapter_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ParseError {
            message: "adapter_version".into(),
        })?
        .to_owned();
    let profile_id = obj
        .get("profile_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ParseError {
            message: "profile_id".into(),
        })?
        .to_owned();
    let profile_version = obj
        .get("profile_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ParseError {
            message: "profile_version".into(),
        })?
        .to_owned();
    let timestamp_skew_ms = obj
        .get("timestamp_skew_ms")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| ParseError {
            message: "timestamp_skew_ms".into(),
        })?;
    let source_metadata = match obj.get("source_metadata") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), v.clone());
            }
            Some(out)
        }
        _ => {
            return Err(ParseError {
                message: "source_metadata must be object or null".into(),
            });
        }
    };
    Ok(CheckContext::new(
        adapter_id,
        adapter_version,
        profile_id,
        profile_version,
        source_metadata,
        timestamp_skew_ms,
    ))
}

fn json_tagged_to_serde(value: &JsonValue) -> Result<Value, ParseError> {
    let obj = as_object(value, "tagged value")?;
    let tag = string_field(obj, "t")?;
    Ok(match tag.as_str() {
        "null" => Value::Null,
        "bool" => Value::Bool(bool_field(obj, "v")?),
        "int" => Value::from(i64_field(obj, "v")?),
        "float" => {
            let f = f64_field(obj, "v")?;
            let num = serde_json::Number::from_f64(f).ok_or_else(|| ParseError {
                message: "non-finite float".into(),
            })?;
            Value::Number(num)
        }
        "str" => Value::String(string_field(obj, "v")?),
        "list" => {
            let items = array_field(obj, "items")?;
            let mut out = Vec::new();
            for item in items {
                out.push(json_tagged_to_serde(&item)?);
            }
            Value::Array(out)
        }
        "map" => {
            let entries = array_field(obj, "entries")?;
            let mut map = serde_json::Map::new();
            for pair in entries {
                let JsonValue::Array(two) = pair else {
                    return Err(ParseError {
                        message: "map entry must be array".into(),
                    });
                };
                if two.len() != 2 {
                    return Err(ParseError {
                        message: "map entry must have length 2".into(),
                    });
                }
                let JsonValue::Str(key) = &two[0] else {
                    return Err(ParseError {
                        message: "map key must be string".into(),
                    });
                };
                map.insert(key.clone(), json_tagged_to_serde(&two[1])?);
            }
            Value::Object(map)
        }
        "tuple" => {
            let items = array_field(obj, "items")?;
            let mut out = Vec::new();
            for item in items {
                out.push(json_tagged_to_serde(&item)?);
            }
            Value::Array(out)
        }
        other => {
            return Err(ParseError {
                message: format!("unknown tagged type {other}"),
            });
        }
    })
}

fn decode_event_value_list(
    construct: &[(String, JsonValue)],
    key: &str,
) -> Result<Vec<EventValue>, ParseError> {
    let items = array_field(construct, key)?;
    items
        .iter()
        .map(|item| {
            let wrapped = as_object(item, "event element")?;
            decode_event_value(wrapped)
        })
        .collect()
}

fn decode_event_value(wrapped: &[(String, JsonValue)]) -> Result<EventValue, ParseError> {
    let format = string_field(wrapped, "format")?;
    match format.as_str() {
        "session" => {
            let entries = array_field(wrapped, "entries")?;
            let event = decode_session_event_inner(&entries)?;
            Ok(EventValue::from_session(event))
        }
        "mapping" => {
            let entries = array_field(wrapped, "entries")?;
            mapping_entries_to_event_value(&entries)
        }
        other => Err(ParseError {
            message: format!("unknown event format {other}"),
        }),
    }
}

fn mapping_entries_to_event_value(entries: &[JsonValue]) -> Result<EventValue, ParseError> {
    let mut pairs = Vec::new();
    for pair in entries {
        let JsonValue::Array(two) = pair else {
            return Err(ParseError {
                message: "mapping pair must be array".into(),
            });
        };
        if two.len() != 2 {
            return Err(ParseError {
                message: "mapping pair must have length 2".into(),
            });
        }
        let JsonValue::Str(key) = &two[0] else {
            return Err(ParseError {
                message: "mapping key must be string".into(),
            });
        };
        let field = json_to_event_field(&two[1])?;
        pairs.push((key.clone(), field));
    }
    Ok(EventValue::Mapping(EventMapping::new(pairs)))
}

fn decode_session_event_inner(entries: &[JsonValue]) -> Result<SessionEvent, ParseError> {
    let id = tagged_string_in_mapping(entries, "id")?;
    let seq = tagged_i64_in_mapping(entries, "seq")?;
    let kind_json = lookup_mapping_value(entries, "kind").ok_or_else(|| ParseError {
        message: "missing kind".into(),
    })?;
    let kind_obj = as_object(kind_json, "kind")?;
    let kind_tag = string_field(kind_obj, "t")?;
    if kind_tag != "str" {
        return Err(ParseError {
            message: "kind.t must be str in vectors".into(),
        });
    }
    let kind = string_field(kind_obj, "v")?;
    let extra_value = lookup_mapping_value(entries, "extra_fields").ok_or_else(|| ParseError {
        message: "missing extra_fields".into(),
    })?;

    let mut event = SessionEvent::new(id, None, seq, "2024-02-29T00:00:00Z", "assistant", kind);
    event.extra_fields = json_to_payload(extra_value)?;
    if let Some(corr_val) = lookup_mapping_value(entries, "correlation_id") {
        let obj = as_object(corr_val, "correlation_id")?;
        let tag = string_field(obj, "t")?;
        event.correlation_id = match tag.as_str() {
            "null" => None,
            "str" => Some(string_field(obj, "v")?),
            _ => {
                return Err(ParseError {
                    message: "correlation_id must be null or str in vectors".into(),
                });
            }
        };
    }
    if let Some(payload_val) = lookup_mapping_value(entries, "payload") {
        event.payload = json_to_payload(payload_val)?;
    }
    Ok(event)
}

fn lookup_mapping_value<'a>(entries: &'a [JsonValue], key: &str) -> Option<&'a JsonValue> {
    for pair in entries {
        let JsonValue::Array(two) = pair else {
            continue;
        };
        if two.len() != 2 {
            continue;
        }
        let JsonValue::Str(k) = &two[0] else {
            continue;
        };
        if k == key {
            return Some(&two[1]);
        }
    }
    None
}

fn tagged_string_in_mapping(entries: &[JsonValue], key: &str) -> Result<String, ParseError> {
    let value = lookup_mapping_value(entries, key).ok_or_else(|| ParseError {
        message: format!("missing key {key}"),
    })?;
    let obj = as_object(value, key)?;
    let tag = string_field(obj, "t")?;
    if tag != "str" {
        return Err(ParseError {
            message: format!("{key}.t must be str"),
        });
    }
    string_field(obj, "v")
}

fn tagged_i64_in_mapping(entries: &[JsonValue], key: &str) -> Result<i64, ParseError> {
    let value = lookup_mapping_value(entries, key).ok_or_else(|| ParseError {
        message: format!("missing key {key}"),
    })?;
    let obj = as_object(value, key)?;
    let tag = string_field(obj, "t")?;
    if tag != "int" {
        return Err(ParseError {
            message: format!("{key}.t must be int"),
        });
    }
    i64_field(obj, "v")
}

fn json_to_event_field(value: &JsonValue) -> Result<EventField, ParseError> {
    let obj = as_object(value, "tagged field")?;
    let tag = string_field(obj, "t")?;
    match tag.as_str() {
        "null" => Ok(EventField::Null),
        "bool" => Ok(EventField::Bool(bool_field(obj, "v")?)),
        "int" => Ok(EventField::Int(i64_field(obj, "v")?)),
        "float" => Ok(EventField::Float(f64_field(obj, "v")?)),
        "str" => Ok(EventField::Str(string_field(obj, "v")?)),
        "map" => {
            let nested = array_field(obj, "entries")?;
            Ok(EventField::Mapping(mapping_array_to_event_mapping(
                &nested,
            )?))
        }
        "list" => {
            let items = array_field(obj, "items")?;
            let mut out = Vec::new();
            for item in items {
                out.push(json_to_event_field(&item)?);
            }
            Ok(EventField::List(out))
        }
        other => Err(ParseError {
            message: format!("unknown field tag {other}"),
        }),
    }
}

fn mapping_array_to_event_mapping(arr: &[JsonValue]) -> Result<EventMapping, ParseError> {
    let mut out = Vec::new();
    for pair in arr {
        let JsonValue::Array(two) = pair else {
            return Err(ParseError {
                message: "mapping pair must be array".into(),
            });
        };
        if two.len() != 2 {
            return Err(ParseError {
                message: "mapping pair must have length 2".into(),
            });
        }
        let JsonValue::Str(key) = &two[0] else {
            return Err(ParseError {
                message: "mapping key must be string".into(),
            });
        };
        let field = json_to_event_field(&two[1])?;
        out.push((key.clone(), field));
    }
    Ok(EventMapping::new(out))
}

fn json_to_payload(value: &JsonValue) -> Result<Payload, ParseError> {
    let obj = as_object(value, "payload")?;
    let tag = string_field(obj, "t")?;
    match tag.as_str() {
        "null" => Ok(Payload::null()),
        "bool" => Ok(Payload::bool_value(bool_field(obj, "v")?)),
        "int" => Ok(Payload::int(i64_field(obj, "v")?)),
        "float" => Ok(Payload::float(f64_field(obj, "v")?)),
        "str" => Ok(Payload::string(string_field(obj, "v")?)),
        "map" => {
            let nested = array_field(obj, "entries")?;
            let mut pairs = Vec::new();
            for pair in nested {
                let JsonValue::Array(two) = pair else {
                    return Err(ParseError {
                        message: "map entry must be array".into(),
                    });
                };
                if two.len() != 2 {
                    return Err(ParseError {
                        message: "map entry must have length 2".into(),
                    });
                }
                let JsonValue::Str(key) = &two[0] else {
                    return Err(ParseError {
                        message: "map key must be string".into(),
                    });
                };
                pairs.push((Payload::string(key.clone()), json_to_payload(&two[1])?));
            }
            Ok(Payload::map(pairs))
        }
        "list" => {
            let items = array_field(obj, "items")?;
            let mut out = Vec::new();
            for item in items {
                out.push(json_to_payload(&item)?);
            }
            Ok(Payload::list(out))
        }
        "tuple" => {
            let items = array_field(obj, "items")?;
            let mut out = Vec::new();
            for item in items {
                out.push(json_to_payload(&item)?);
            }
            Ok(Payload::tuple(out))
        }
        other => Err(ParseError {
            message: format!("unknown payload tag {other}"),
        }),
    }
}

// --- minimal JSON (vectors.json) ---

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Str(String),
    Number(i64),
    Float(f64),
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

fn parse_object_only(input: &str) -> Result<Vec<(String, JsonValue)>, ParseError> {
    let (value, rest) = parse_value(input.trim_start())?;
    if !rest.trim().is_empty() {
        return Err(ParseError {
            message: "trailing JSON".into(),
        });
    }
    Ok(as_object(&value, "root")?.to_vec())
}

fn parse_document_with_meta(input: &str) -> Result<ParsedDocument, ParseError> {
    let (value, rest) = parse_value(input.trim_start())?;
    if !rest.trim().is_empty() {
        return Err(ParseError {
            message: "trailing JSON".into(),
        });
    }
    let JsonValue::Object(root) = value else {
        return Err(ParseError {
            message: "root must be object".into(),
        });
    };
    let vectors = root
        .iter()
        .find(|(k, _)| k == "vectors")
        .ok_or_else(|| ParseError {
            message: "missing vectors".into(),
        })?;
    let JsonValue::Array(items) = &vectors.1 else {
        return Err(ParseError {
            message: "vectors must be array".into(),
        });
    };
    let cases: Result<Vec<VectorCase>, _> = items.iter().map(parse_vector_case).collect();
    Ok(ParsedDocument {
        meta: root.clone(),
        cases: cases?,
    })
}

fn parse_vector_case(value: &JsonValue) -> Result<VectorCase, ParseError> {
    let obj = as_object(value, "vector")?;
    let id = string_field(obj, "id")?;
    let construct = object_field(obj, "construct")?.to_vec();
    let expected = object_field(obj, "expected")?.to_vec();
    Ok(VectorCase {
        id,
        construct,
        expected,
    })
}

fn as_object<'a>(value: &'a JsonValue, ctx: &str) -> Result<&'a [(String, JsonValue)], ParseError> {
    match value {
        JsonValue::Object(obj) => Ok(obj),
        _ => Err(ParseError {
            message: format!("{ctx} must be object"),
        }),
    }
}

fn object_field<'a>(
    obj: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a [(String, JsonValue)], ParseError> {
    let value = obj
        .iter()
        .find(|(k, _)| k == key)
        .ok_or_else(|| ParseError {
            message: format!("missing key {key}"),
        })?;
    as_object(&value.1, key)
}

fn string_field(obj: &[(String, JsonValue)], key: &str) -> Result<String, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        Some((_, JsonValue::Str(s))) => Ok(s.clone()),
        _ => Err(ParseError {
            message: format!("{key} must be string"),
        }),
    }
}

fn bool_field(obj: &[(String, JsonValue)], key: &str) -> Result<bool, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        Some((_, JsonValue::Bool(b))) => Ok(*b),
        _ => Err(ParseError {
            message: format!("{key} must be bool"),
        }),
    }
}

fn i64_field(obj: &[(String, JsonValue)], key: &str) -> Result<i64, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        Some((_, JsonValue::Number(n))) => Ok(*n),
        _ => Err(ParseError {
            message: format!("{key} must be number"),
        }),
    }
}

fn f64_field(obj: &[(String, JsonValue)], key: &str) -> Result<f64, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        Some((_, JsonValue::Float(f))) => Ok(*f),
        _ => Err(ParseError {
            message: format!("{key} must be float"),
        }),
    }
}

fn usize_field(obj: &[(String, JsonValue)], key: &str) -> Result<usize, ParseError> {
    let n = i64_field(obj, key)?;
    usize::try_from(n).map_err(|_| ParseError {
        message: format!("{key} must fit usize"),
    })
}

fn array_field(obj: &[(String, JsonValue)], key: &str) -> Result<Vec<JsonValue>, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        Some((_, JsonValue::Array(items))) => Ok(items.clone()),
        _ => Err(ParseError {
            message: format!("{key} must be array"),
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
    let first = input.as_bytes()[0];
    match first {
        b'n' => parse_literal(input, "null", JsonValue::Null),
        b't' => parse_literal(input, "true", JsonValue::Bool(true)),
        b'f' => parse_literal(input, "false", JsonValue::Bool(false)),
        b'"' => parse_string(input).map(|(s, rest)| (JsonValue::Str(s), rest)),
        b'[' => parse_array(input),
        b'{' => parse_object(input),
        b'0'..=b'9' | b'-' => parse_numeric_value(input),
        _ => Err(ParseError {
            message: "invalid JSON value".into(),
        }),
    }
}

fn parse_numeric_value(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    let negative = bytes.first() == Some(&b'-');
    if negative {
        idx += 1;
    }
    if idx >= bytes.len() || !bytes[idx].is_ascii_digit() {
        return Err(ParseError {
            message: "invalid number".into(),
        });
    }
    let start_digits = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        if idx >= bytes.len() || !bytes[idx].is_ascii_digit() {
            return Err(ParseError {
                message: "invalid float".into(),
            });
        }
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        let slice = &input[..idx];
        let value: f64 = slice.parse().map_err(|_| ParseError {
            message: "float overflow".into(),
        })?;
        let parsed = if negative { -value } else { value };
        return Ok((JsonValue::Float(parsed), &input[idx..]));
    }
    let digits = &input[start_digits..idx];
    let magnitude: i64 = digits.parse().map_err(|_| ParseError {
        message: "number overflow".into(),
    })?;
    let value = if negative { -magnitude } else { magnitude };
    Ok((JsonValue::Number(value), &input[idx..]))
}

fn parse_literal<'a>(
    input: &'a str,
    word: &str,
    value: JsonValue,
) -> Result<(JsonValue, &'a str), ParseError> {
    if let Some(stripped) = input.strip_prefix(word) {
        Ok((value, stripped))
    } else {
        Err(ParseError {
            message: format!("expected {word}"),
        })
    }
}

fn parse_array(input: &str) -> Result<(JsonValue, &str), ParseError> {
    let mut rest = &input[1..];
    let mut items = Vec::new();
    rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix(']') {
        return Ok((JsonValue::Array(items), stripped));
    }
    loop {
        let (item, tail) = parse_value(rest)?;
        items.push(item);
        rest = tail.trim_start();
        if let Some(stripped) = rest.strip_prefix(']') {
            return Ok((JsonValue::Array(items), stripped));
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
    let mut rest = &input[1..];
    let mut items = Vec::new();
    rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('}') {
        return Ok((JsonValue::Object(items), stripped));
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
        if let Some(stripped) = rest.strip_prefix('}') {
            return Ok((JsonValue::Object(items), stripped));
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
            '"' => {
                let rest_idx = idx + 1;
                return Ok((out, &input[rest_idx + 1..]));
            }
            '\\' => {
                let (_, esc) = chars.next().ok_or_else(|| ParseError {
                    message: "bad escape".into(),
                })?;
                match esc {
                    '"' | '\\' | '/' => out.push(esc),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                        if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                            return Err(ParseError {
                                message: "bad \\u escape".into(),
                            });
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| ParseError {
                            message: "bad \\u value".into(),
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
