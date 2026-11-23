//! Module-surface parity for `sesslint.checks.ordering` against pinned Python vectors.
//!
//! Exercises [`check_ordering`], [`ordering_record`], and [`ALL`] on silent,
//! negative-skew error, and SL008 firing/aggregated cases.

use checks::ordering::{check_ordering, ordering_record, ALL};
use model::canonical::{Payload, SessionEvent};
use model::events::EventValue;
use model::finding::{DictValue, Finding};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::PathBuf;

const VECTORS_REL: &str = "../../parity/vectors/checks.ordering/vectors.json";
const MANIFEST_REL: &str = "../../parity/vectors/checks.ordering/manifest.json";
const EXPECTED_VECTOR_COUNT: usize = 11;

const EXPECTED_SCHEMA: &str = "sesslint.parity-module-vectors/v1";
const EXPECTED_MODULE: &str = "sesslint.checks.ordering";
const EXPECTED_PYTHON_COMMIT: &str = "02694d537104659df66cdd084354739f3cccc440";
const EXPECTED_CHECKS_ORDERING_RS_SHA256: &str =
    "5832e89295ea5e30f3631a7ca5dda93e227e981c2e8ab5bebd67275b181ee720";
const EXPECTED_VECTORS_SHA256: &str =
    "2bf197255e1e6b0751aad215f51dc5a873fd0464d4e3b57c033329c4ae2c93dc";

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
fn ordering_module_parity_vectors() {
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
        string_field(meta, "checks_ordering_rs_sha256").expect("checks_ordering_rs_sha256"),
        EXPECTED_CHECKS_ORDERING_RS_SHA256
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
        gaps.iter().all(|item| matches!(
            item,
            JsonValue::Str(s)
                if !s.contains("FINGERPRINT_CODEC_UNAVAILABLE")
                    && !s.contains("skew 0")
                    && !s.contains("max_delta_ms")
        )),
        "ordering SL008 findings are asserted; stale finding gaps must stay out"
    );
    let gap_markers = ["Option<i64>", "_parse_ts"];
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
        "ordering_events" => {
            let events = decode_event_value_list(&case.construct, "events").expect("events");
            let source_path = string_field(&case.construct, "source_path").ok();
            let skew = optional_i64_field(&case.construct, "timestamp_skew_ms")
                .expect("timestamp_skew_ms field");

            if let Ok(msg) = string_field(&case.expected, "ordering_error") {
                let err = ordering_record(&events, None, skew).unwrap_err();
                assert_eq!(err.to_string(), msg, "{}", case.id);
                let err2 =
                    check_ordering(&events, source_path.as_deref(), None, None, skew).unwrap_err();
                assert_eq!(err2.to_string(), msg, "{}", case.id);
                return;
            }

            if let Ok(expected_findings) = array_field(&case.expected, "findings") {
                let findings = check_ordering(&events, source_path.as_deref(), None, None, skew)
                    .unwrap_or_else(|err| panic!("{}: check_ordering: {err}", case.id));
                assert_eq!(findings.len(), expected_findings.len(), "{}", case.id);
                for (idx, item) in expected_findings.iter().enumerate() {
                    let obj = as_object(item, "finding").expect("finding object");
                    let f = &findings[idx];
                    assert_eq!(
                        f.code(),
                        string_field(obj, "code").expect("code"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.severity().as_str(),
                        string_field(obj, "severity").expect("severity"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.repairability().as_str(),
                        string_field(obj, "repairability").expect("repairability"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.fingerprint(),
                        string_field(obj, "fingerprint").expect("fingerprint"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.message(),
                        string_field(obj, "message").expect("message"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.source().path(),
                        string_field(obj, "source_path").expect("source_path"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.source().line(),
                        optional_nullable_i64_field(obj, "source_line").expect("source_line"),
                        "{}[{idx}]",
                        case.id
                    );
                    assert_eq!(
                        f.source().record_id(),
                        optional_nullable_string_field(obj, "record_id")
                            .expect("record_id")
                            .as_deref(),
                        "{}[{idx}]",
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
                return;
            }

            let record = ordering_record(&events, None, skew)
                .unwrap_or_else(|err| panic!("{}: ordering_record: {err}", case.id));
            if bool_field(&case.expected, "ordering_record_none").expect("ordering_record_none") {
                assert!(record.is_none(), "{}", case.id);
            }

            let check_findings_len =
                usize_field(&case.expected, "check_findings_len").expect("check_findings_len");
            let findings = check_ordering(&events, source_path.as_deref(), None, None, skew)
                .unwrap_or_else(|err| panic!("{}: check_ordering: {err}", case.id));
            assert_eq!(findings.len(), check_findings_len, "{}", case.id);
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
    let value = obj
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| ParseError {
            message: format!("missing field {key}"),
        })?;
    let entries = as_object(value, key)?;
    entries
        .iter()
        .map(|(k, v)| Ok((k.clone(), json_to_dict_value(v)?)))
        .collect()
}

fn optional_nullable_i64_field(
    obj: &[(String, JsonValue)],
    key: &str,
) -> Result<Option<i64>, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        None | Some((_, JsonValue::Null)) => Ok(None),
        Some((_, JsonValue::Number(n))) => Ok(Some(*n)),
        _ => Err(ParseError {
            message: format!("{key} must be number or null"),
        }),
    }
}

fn optional_nullable_string_field(
    obj: &[(String, JsonValue)],
    key: &str,
) -> Result<Option<String>, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        None | Some((_, JsonValue::Null)) => Ok(None),
        Some((_, JsonValue::Str(s))) => Ok(Some(s.clone())),
        _ => Err(ParseError {
            message: format!("{key} must be string or null"),
        }),
    }
}

fn optional_i64_field(obj: &[(String, JsonValue)], key: &str) -> Result<Option<i64>, ParseError> {
    match obj.iter().find(|(k, _)| k == key) {
        None => Ok(None),
        Some((_, JsonValue::Number(n))) => Ok(Some(*n)),
        _ => Err(ParseError {
            message: format!("{key} must be number or absent"),
        }),
    }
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
            let event = decode_session_event_ordering(&entries)?;
            Ok(EventValue::from_session(event))
        }
        other => Err(ParseError {
            message: format!("ordering vectors use session format only, got {other}"),
        }),
    }
}

fn decode_session_event_ordering(entries: &[JsonValue]) -> Result<SessionEvent, ParseError> {
    let id = tagged_string_in_mapping(entries, "id")?;
    let parent_id = optional_tagged_string_in_mapping(entries, "parent_id")?;
    let seq = tagged_i64_in_mapping(entries, "seq")?;
    let ts = tagged_string_in_mapping(entries, "ts")?;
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
    let actor = tagged_string_in_mapping(entries, "actor")?;
    let extra_value = lookup_mapping_value(entries, "extra_fields").ok_or_else(|| ParseError {
        message: "missing extra_fields".into(),
    })?;

    let mut event = SessionEvent::new(id, parent_id, seq, ts, actor, kind);
    event.extra_fields = json_to_payload(extra_value)?;
    Ok(event)
}

fn optional_tagged_string_in_mapping(
    entries: &[JsonValue],
    key: &str,
) -> Result<Option<String>, ParseError> {
    let value = lookup_mapping_value(entries, key).ok_or_else(|| ParseError {
        message: format!("missing key {key}"),
    })?;
    let obj = as_object(value, key)?;
    let tag = string_field(obj, "t")?;
    match tag.as_str() {
        "null" => Ok(None),
        "str" => Ok(Some(string_field(obj, "v")?)),
        _ => Err(ParseError {
            message: format!("{key}.t must be null or str"),
        }),
    }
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
