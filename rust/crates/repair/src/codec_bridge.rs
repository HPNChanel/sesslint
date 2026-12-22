//! Shared internal helpers bridging planner/event values to the `codec` crate.
//!
//! Keeps `codec::canonical_codec` normalization and `codec::determinism`
//! hashing in one place so `vetting`, `writeback`, `planner`, and `executor`
//! avoid duplicating recursive walkers or SHA-256 wrappers.

use std::fmt::Write as _;

use checks::abstention::{AffectedRegion, PyInt, RangesInput};
use codec::canonical_codec::{CanonicalError, ObjectKey, Value};
use codec::determinism::{repeat_hash, HashInput};
use model::errors::SchemaError;
use model::events::{EventField, EventMapping};

use crate::planner::{PlanKey, PlanValue};

/// Build a [`CanonicalError::Schema`] from a static or formatted message.
pub(crate) fn canonical_schema_error(message: impl Into<String>) -> CanonicalError {
    CanonicalError::Schema(SchemaError::new(message))
}

/// Maximum container nesting matching `codec::canonical_codec::ENCODE_MAX_CONTAINERS`.
const MAX_BRIDGE_DEPTH: usize = 993;

/// Convert a [`PlanValue`] tree into a [`codec::canonical_codec::Value`].
///
/// Non-string dictionary keys become [`ObjectKey::NonString`] and unserializable
/// variants become [`Value::Foreign`] so `codec::canonical_codec` emits the exact
/// Python rejection messages.
pub(crate) fn plan_value_to_codec(value: &PlanValue) -> Result<Value, CanonicalError> {
    enum Work<'a> {
        Visit { node: &'a PlanValue, depth: usize },
        BuildList { len: usize },
        BuildObject { keys: Vec<ObjectKey> },
    }

    let mut stack = vec![Work::Visit {
        node: value,
        depth: 0,
    }];
    let mut ready: Vec<Value> = Vec::new();

    while let Some(item) = stack.pop() {
        match item {
            Work::Visit { node, depth } => match node {
                PlanValue::None => ready.push(Value::null()),
                PlanValue::Bool(flag) => ready.push(Value::bool(*flag)),
                PlanValue::Int(number) => ready.push(Value::int_i128(*number)),
                PlanValue::Float(bits) => ready.push(Value::float(f64::from_bits(*bits))),
                PlanValue::Str(text) => ready.push(Value::string(text)),
                PlanValue::Bytes(_) => ready.push(Value::foreign("bytes")),
                PlanValue::Other { type_name } => ready.push(Value::foreign(type_name)),
                PlanValue::List(items) | PlanValue::Tuple(items) => {
                    if depth >= MAX_BRIDGE_DEPTH {
                        return Err(canonical_schema_error(
                            "Object nesting depth exceeded during canonical serialization",
                        ));
                    }
                    let next_depth = depth + 1;
                    stack.push(Work::BuildList { len: items.len() });
                    for elem in items.iter().rev() {
                        stack.push(Work::Visit {
                            node: elem,
                            depth: next_depth,
                        });
                    }
                }
                PlanValue::Map(entries) => {
                    if depth >= MAX_BRIDGE_DEPTH {
                        return Err(canonical_schema_error(
                            "Object nesting depth exceeded during canonical serialization",
                        ));
                    }
                    let keys = entries
                        .iter()
                        .map(|(key, _)| plan_key_to_object_key(key))
                        .collect();
                    let next_depth = depth + 1;
                    stack.push(Work::BuildObject { keys });
                    for (_, val) in entries.iter().rev() {
                        stack.push(Work::Visit {
                            node: val,
                            depth: next_depth,
                        });
                    }
                }
            },
            Work::BuildList { len } => {
                let start = ready.len().saturating_sub(len);
                let items = ready.split_off(start);
                ready.push(Value::array(items));
            }
            Work::BuildObject { keys } => {
                let start = ready.len().saturating_sub(keys.len());
                let vals = ready.split_off(start);
                let pairs = keys.into_iter().zip(vals).collect();
                ready.push(Value::object(pairs));
            }
        }
    }

    ready.pop().ok_or_else(|| {
        canonical_schema_error("Canonical serialization error: bridge stack underflow")
    })
}

/// Convert [`PlanKey`]/[`PlanValue`] slice entries directly into a codec [`Value::Object`].
pub(crate) fn plan_kv_to_codec(entries: &[(PlanKey, PlanValue)]) -> Result<Value, CanonicalError> {
    let mut pairs = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        pairs.push((plan_key_to_object_key(key), plan_value_to_codec(value)?));
    }
    Ok(Value::object(pairs))
}

/// Convert string-keyed [`PlanValue`] pairs into a [`codec::canonical_codec::Value`] object.
pub(crate) fn plan_entries_to_codec(
    entries: &[(String, PlanValue)],
) -> Result<Value, CanonicalError> {
    let mut pairs = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        pairs.push((ObjectKey::string(key), plan_value_to_codec(value)?));
    }
    Ok(Value::object(pairs))
}

/// Convert an [`EventMapping`] into a [`codec::canonical_codec::Value`] object iteratively.
pub(crate) fn mapping_to_codec(mapping: &EventMapping) -> Result<Value, CanonicalError> {
    enum Work<'a> {
        Visit { node: &'a EventField, depth: usize },
        BuildList { len: usize },
        BuildObject { keys: Vec<ObjectKey> },
    }

    let entries = mapping.entries();
    let mut stack = Vec::new();
    let keys: Vec<ObjectKey> = entries.iter().map(|(k, _)| ObjectKey::string(k)).collect();
    stack.push(Work::BuildObject { keys });
    for (_, val) in entries.iter().rev() {
        stack.push(Work::Visit {
            node: val,
            depth: 1,
        });
    }

    let mut ready: Vec<Value> = Vec::new();
    while let Some(item) = stack.pop() {
        match item {
            Work::Visit { node, depth } => match node {
                EventField::Null => ready.push(Value::null()),
                EventField::Bool(flag) => ready.push(Value::bool(*flag)),
                EventField::Int(number) => ready.push(Value::int(*number)),
                EventField::Float(number) => ready.push(Value::float(*number)),
                EventField::Str(text) => ready.push(Value::string(text)),
                EventField::List(items) => {
                    if depth >= MAX_BRIDGE_DEPTH {
                        return Err(canonical_schema_error(
                            "Object nesting depth exceeded during canonical serialization",
                        ));
                    }
                    let next_depth = depth + 1;
                    stack.push(Work::BuildList { len: items.len() });
                    for elem in items.iter().rev() {
                        stack.push(Work::Visit {
                            node: elem,
                            depth: next_depth,
                        });
                    }
                }
                EventField::Mapping(inner) => {
                    if depth >= MAX_BRIDGE_DEPTH {
                        return Err(canonical_schema_error(
                            "Object nesting depth exceeded during canonical serialization",
                        ));
                    }
                    let inner_entries = inner.entries();
                    let inner_keys = inner_entries
                        .iter()
                        .map(|(k, _)| ObjectKey::string(k))
                        .collect();
                    let next_depth = depth + 1;
                    stack.push(Work::BuildObject { keys: inner_keys });
                    for (_, val) in inner_entries.iter().rev() {
                        stack.push(Work::Visit {
                            node: val,
                            depth: next_depth,
                        });
                    }
                }
            },
            Work::BuildList { len } => {
                let start = ready.len().saturating_sub(len);
                let items = ready.split_off(start);
                ready.push(Value::array(items));
            }
            Work::BuildObject { keys } => {
                let start = ready.len().saturating_sub(keys.len());
                let vals = ready.split_off(start);
                let pairs = keys.into_iter().zip(vals).collect();
                ready.push(Value::object(pairs));
            }
        }
    }

    ready.pop().ok_or_else(|| {
        canonical_schema_error("Canonical serialization error: mapping bridge stack underflow")
    })
}

/// Escape non-ASCII Unicode scalars in canonical UTF-8 JSON to match Python `ensure_ascii=True`.
pub(crate) fn escape_non_ascii_json(utf8_json: &str) -> String {
    if utf8_json.is_ascii() {
        return utf8_json.to_owned();
    }
    let mut out = String::with_capacity(utf8_json.len());
    for ch in utf8_json.chars() {
        if ch <= '\x7f' {
            out.push(ch);
        } else {
            let mut buf = [0_u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

/// Serialize string-keyed entries as compact sorted ASCII JSON (`json.dumps(..., sort_keys=True, separators=(",", ":"))`).
pub(crate) fn plan_entries_to_ascii_json(
    entries: &[(String, PlanValue)],
) -> Result<String, CanonicalError> {
    let codec_val = plan_entries_to_codec(entries)?;
    let bytes = codec::canonical_codec::canonical_json_bytes(&codec_val, false)?;
    let utf8 = std::str::from_utf8(&bytes)
        .map_err(|_| canonical_schema_error("Canonical JSON bytes were not valid UTF-8"))?;
    Ok(escape_non_ascii_json(utf8))
}

/// Hash raw bytes via `codec::determinism::repeat_hash`, returning lowercase SHA-256 hex.
pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> Result<String, CanonicalError> {
    repeat_hash(HashInput::Bytes(bytes))
}

pub(crate) fn plan_key_to_object_key(key: &PlanKey) -> ObjectKey {
    match key {
        PlanKey::Str(text) => ObjectKey::string(text.clone()),
        PlanKey::Int(number) => ObjectKey::non_string(number.to_string()),
        PlanKey::Bool(true) => ObjectKey::non_string("True"),
        PlanKey::Bool(false) => ObjectKey::non_string("False"),
        PlanKey::None => ObjectKey::non_string("None"),
        PlanKey::Float(_) => ObjectKey::non_string("<float>"),
        PlanKey::Bytes(_) => ObjectKey::non_string("<bytes>"),
        PlanKey::Other { type_name } => ObjectKey::non_string((*type_name).to_owned()),
    }
}

/// Construct an unproven fail-closed [`AffectedRegion`] for recipe fallback paths.
pub(crate) fn unproven_affected_region() -> AffectedRegion {
    AffectedRegion::new(
        std::iter::empty::<PyInt>(),
        std::iter::empty::<&str>(),
        RangesInput::Sequence(Vec::new()),
        true,
    )
    .unwrap_or_default()
}
