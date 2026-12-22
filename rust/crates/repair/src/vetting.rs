//! Validate an untrusted repair plan against the current source (B20).
//!
//! Port of `src/sesslint/repair/vetting.py` lines 1–67
//! @ `e91d50b2ecea57ef4dd900e3b0b87b14946e847e`.
//!
//! [`_plan_step_identity`] drops `seq` from [`PlanStep::to_dict`] and stops.
//! The next Python call is `json.dumps`. This crate does not have
//! `json.dumps`. [`Display`](fmt::Display) is [`JSON_DUMPS_UNAVAILABLE`].
//! No JSON text is built.
//!
//! [`vet_plan`] calls [`compute_events_source_hash`] before the membership
//! test. A hash error is [`VetPlanError::SourceHash`] and is not replaced
//! with a digest. When the plan `source_hash` equals neither the caller
//! hash nor that events hash, the result is [`PlanSourceMismatch`].
//! [`Display`](fmt::Display) is the pin sentence. [`plan`] is not called
//! on that arm.
//!
//! Otherwise [`plan`] is called with the supplied profile, policy, and
//! `source_hash`. That function stops at
//! `sesslint.repair.recipes_conservative.register_all`. [`VetPlanError::Plan`]
//! carries that [`PlanError`]. Steps are not compared. Success is
//! [`Infallible`]. The error is not turned into
//! [`RepairRefused`](crate::errors::RepairRefused).

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use codec::canonical_codec::CanonicalError;
use model::finding::Finding;

use crate::codec_bridge::plan_entries_to_ascii_json;
use crate::errors::{PlanSourceMismatch, RepairRefused};
use crate::planner::{
    compute_events_source_hash, plan, PlanError, PlanPolicy, PlanProfile, PlanStep, PlanValue,
    RepairPlan, SourceHashError, SourceHashEvent,
};

/// `json.dumps` compatibility constant (retained for backwards compatibility).
pub const JSON_DUMPS_UNAVAILABLE: &str = "json.dumps is not available";

/// Legacy unavailable marker retained for backwards compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonDumpsUnavailable;

impl fmt::Display for JsonDumpsUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(JSON_DUMPS_UNAVAILABLE)
    }
}

impl Error for JsonDumpsUnavailable {}

/// Failure from [`vet_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VetPlanError {
    /// [`compute_events_source_hash`] failed. The error is unchanged.
    SourceHash(SourceHashError),
    /// The plan `source_hash` matched neither compared hash.
    PlanSourceMismatch(PlanSourceMismatch),
    /// [`plan`] failed. The error is unchanged.
    Plan(PlanError),
    /// Supplied plan diverges from what the planner derives now (B20).
    RepairRefused(RepairRefused),
    /// Canonical JSON encoding of a step failed.
    Canonical(CanonicalError),
}

impl fmt::Display for VetPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceHash(error) => error.fmt(formatter),
            Self::PlanSourceMismatch(error) => error.fmt(formatter),
            Self::Plan(error) => error.fmt(formatter),
            Self::RepairRefused(error) => error.fmt(formatter),
            Self::Canonical(error) => error.fmt(formatter),
        }
    }
}

impl Error for VetPlanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SourceHash(error) => Some(error),
            Self::PlanSourceMismatch(error) => Some(error),
            Self::Plan(error) => Some(error),
            Self::RepairRefused(error) => Some(error),
            Self::Canonical(error) => Some(error),
        }
    }
}

fn step_body_without_seq(step: &PlanStep) -> Vec<(String, PlanValue)> {
    step.to_dict()
        .into_iter()
        .filter(|(key, _value)| key != "seq")
        .collect()
}

/// Python: `_plan_step_identity`.
///
/// Builds [`PlanStep::to_dict`] without `seq` and encodes compact sorted ASCII
/// JSON (`json.dumps(body, sort_keys=True, separators=(",", ":"))`).
pub fn _plan_step_identity(step: &PlanStep) -> Result<String, CanonicalError> {
    let body = step_body_without_seq(step);
    plan_entries_to_ascii_json(&body)
}

/// Python: `vet_plan`.
///
/// [`compute_events_source_hash`] runs first, including when `source_hash`
/// already equals the plan hash. Its error is returned unchanged.
/// Membership then accepts the caller hash or the events hash. Any other
/// plan hash returns [`PlanSourceMismatch`] with the pin sentence and does
/// not call [`plan`].
///
/// A matching hash calls [`plan`] with the supplied profile, policy, and
/// `source_hash`. `acknowledge_side_effects` and `input_format` are passed
/// through. [`plan`] stops at
/// `sesslint.repair.recipes_conservative.register_all`. That [`PlanError`]
/// is returned unchanged. Steps are not compared.
///
/// # Errors
///
/// Returns [`VetPlanError`]. Success is [`Infallible`], so a vetted plan is
/// not returned. This function does not panic.
pub fn vet_plan(
    supplied: &RepairPlan,
    findings: &[Finding],
    events: &[SourceHashEvent],
    source_hash: &str,
    acknowledge_side_effects: bool,
    input_format: &str,
) -> Result<(), VetPlanError> {
    let events_hash = compute_events_source_hash(events).map_err(VetPlanError::SourceHash)?;
    let plan_hash = supplied.source_hash();
    if plan_hash != source_hash && plan_hash != events_hash.as_str() {
        return Err(VetPlanError::PlanSourceMismatch(PlanSourceMismatch::new(
            format!(
                "Plan source_hash mismatch: plan '{plan_hash}' matches neither source file SHA-256 ('{source_hash}') nor the source events hash"
            ),
        )));
    }
    let profile = PlanProfile::str_value(supplied.profile());
    let policy = PlanPolicy::str_value(supplied.policy());
    let expected = plan(
        findings,
        events,
        &profile,
        Some(plan_hash),
        &policy,
        acknowledge_side_effects,
        Some(input_format),
    )
    .map_err(VetPlanError::Plan)?;

    let mut positions: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, step) in expected.steps().iter().enumerate() {
        let identity = _plan_step_identity(step).map_err(VetPlanError::Canonical)?;
        positions.entry(identity).or_default().push(idx);
    }
    let mut sorted_supplied = supplied.steps().to_vec();
    sorted_supplied.sort_by_key(PlanStep::seq);
    let mut previous: Option<usize> = None;
    for step in &sorted_supplied {
        let identity = _plan_step_identity(step).map_err(VetPlanError::Canonical)?;
        let matched = positions.get(&identity).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| previous.is_none_or(|prev| idx > prev))
        });
        let Some(next_idx) = matched else {
            return Err(VetPlanError::RepairRefused(RepairRefused::new(format!(
                "Plan step {} (recipe '{}') is not a repair sesslint derives for this source now; export the plan from this exact file (same name and bytes) with this sesslint version",
                step.seq(),
                step.recipe()
            ))));
        };
        previous = Some(next_idx);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use model::canonical::SessionEvent;
    use model::codes::{Repairability, Severity};
    use model::events::{EventField, EventMapping, PYTHON_STR_UNREPRESENTABLE};
    use model::finding::{Finding, FindingInput, PyValue, SourceRef, SCHEMA_VERSION};

    use crate::errors::{PlanSourceMismatch, RepairRefused};
    use crate::planner::{
        compute_events_source_hash, plan, Blocked, Loss, PlanError, PlanPolicy, PlanProfile,
        PlanStep, PlanStepFields, PlanValue, RepairPlan, RepairPlanFields, SourceHashError,
        SourceHashEvent, EMPTY_EVENTS_HASH, PLAN_VERSION,
    };

    use super::{step_body_without_seq, vet_plan, VetPlanError, _plan_step_identity};

    fn is_digest(text: &str) -> bool {
        text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn assert_no_payload(text: &str) {
        assert!(!is_digest(text), "{text}");
        assert!(!text.contains(EMPTY_EVENTS_HASH), "{text}");
        assert!(!text.contains("synthetic-recipe"), "{text}");
        assert!(!text.contains("synthetic-blocked"), "{text}");
        assert!(!text.contains("synthetic target marker"), "{text}");
        assert!(!text.contains("synthetic-fingerprint"), "{text}");
        assert!(!text.contains("0123456789abcdef"), "{text}");
        assert!(!text.contains("SL203"), "{text}");
        assert!(!text.contains("SL108"), "{text}");
        assert!(!text.contains("rec-synthetic"), "{text}");
        assert!(!text.contains("echo-me"), "{text}");
        assert!(!text.contains("evt-synthetic"), "{text}");
        assert!(!text.contains("evt-a"), "{text}");
        assert!(!text.contains("derives for this source now"), "{text}");
        assert!(!text.contains("same name and bytes"), "{text}");
        assert!(!text.contains("PLAN_SOURCE_MISMATCH"), "{text}");
        assert!(!text.contains("REPAIR_REFUSED"), "{text}");
        assert!(!text.contains('{'), "{text}");
        assert!(!text.contains("discarded-suffix"), "{text}");
    }

    fn assert_not_repair_refused(err: &VetPlanError) {
        assert_no_payload(&err.to_string());
        if let Some(source) = err.source() {
            assert!(source.downcast_ref::<RepairRefused>().is_none());
        }
    }

    fn step_at(seq: i128, lossy: bool) -> PlanStep {
        let mut fields = PlanStepFields::new(seq, "synthetic-recipe", "0123456789abcdef", Some(0));
        if lossy {
            fields.lossy = true;
            fields.loss = vec![("discarded-suffix".to_owned(), 2)];
        }
        PlanStep::try_new(fields).expect("step")
    }

    fn marker_finding() -> Finding {
        let source =
            SourceRef::try_new("<canonical>", None, Some("rec-synthetic")).expect("source");
        Finding::try_new(FindingInput {
            code: PyValue::string("SL203"),
            severity: PyValue::severity(Severity::Error),
            repairability: PyValue::repairability(Repairability::Manual),
            message: PyValue::string("synthetic target marker"),
            source: PyValue::source(source),
            related_ids: PyValue::tuple(Vec::new()),
            fingerprint: PyValue::string("0123456789abcdef"),
            schema_version: PyValue::string(SCHEMA_VERSION),
            message_template: PyValue::None,
            evidence: PyValue::None,
        })
        .expect("finding")
    }

    fn supplied_plan(source_hash: &str, profile: &str, policy: &str) -> RepairPlan {
        RepairPlan::new(RepairPlanFields {
            source_hash: source_hash.to_owned(),
            profile: profile.to_owned(),
            steps: vec![step_at(41, true)],
            blocked: vec![Blocked::new(
                "0123456789abcdef",
                "SL108",
                "synthetic-blocked",
            )],
            loss_accounting: Loss::default(),
            fingerprint: "synthetic-fingerprint".to_owned(),
            version: PLAN_VERSION.to_owned(),
            policy: policy.to_owned(),
        })
    }

    fn planner_error(
        supplied: &RepairPlan,
        findings: &[Finding],
        events: &[SourceHashEvent],
        acknowledge_side_effects: bool,
        input_format: &str,
    ) -> PlanError {
        plan(
            findings,
            events,
            &PlanProfile::str_value(supplied.profile()),
            Some(supplied.source_hash()),
            &PlanPolicy::str_value(supplied.policy()),
            acknowledge_side_effects,
            Some(input_format),
        )
        .expect_err("planner seam")
    }

    fn vet(
        supplied: &RepairPlan,
        findings: &[Finding],
        events: &[SourceHashEvent],
        source_hash: &str,
        acknowledge_side_effects: bool,
        input_format: &str,
    ) -> VetPlanError {
        let err = vet_plan(
            supplied,
            findings,
            events,
            source_hash,
            acknowledge_side_effects,
            input_format,
        )
        .expect_err("vet_plan stops");
        assert_not_repair_refused(&err);
        err
    }

    #[test]
    fn plan_step_identity_omits_seq_and_encodes_canonical_ascii_json() {
        let seq_one = step_at(1, false);
        let seq_other = step_at(99, false);
        let lossy = step_at(41, true);
        assert_ne!(seq_one.to_dict(), seq_other.to_dict());
        assert_eq!(
            step_body_without_seq(&seq_one),
            step_body_without_seq(&seq_other)
        );
        assert!(step_body_without_seq(&seq_one)
            .iter()
            .all(|(key, _value)| key != "seq"));
        assert!(step_body_without_seq(&seq_one).iter().any(|(key, value)| {
            key == "recipe" && value == &PlanValue::str_value("synthetic-recipe")
        }));
        assert_eq!(
            step_body_without_seq(&seq_one).len() + 1,
            seq_one.to_dict().len()
        );
        assert!(step_body_without_seq(&lossy)
            .iter()
            .any(|(key, _value)| key == "loss"));
        assert_ne!(
            step_body_without_seq(&seq_one).len(),
            step_body_without_seq(&lossy).len()
        );

        let plain_id = _plan_step_identity(&seq_one).expect("plain");
        let other_id = _plan_step_identity(&seq_other).expect("other seq");
        let lossy_id = _plan_step_identity(&lossy).expect("lossy");
        assert_eq!(plain_id, other_id);
        assert_ne!(plain_id, lossy_id);
        assert_eq!(
            plain_id,
            r#"{"min_policy":"conservative","params":{},"recipe":"synthetic-recipe","recipe_version":"1.0.0","target_finding_fp":"0123456789abcdef","target_index":0}"#
        );
        assert_eq!(
            lossy_id,
            r#"{"loss":{"discarded-suffix":2},"lossy":true,"min_policy":"conservative","params":{},"recipe":"synthetic-recipe","recipe_version":"1.0.0","target_finding_fp":"0123456789abcdef","target_index":0}"#
        );
    }

    #[test]
    fn events_hash_failure_is_propagated_before_membership() {
        let _lock = crate::registry::test_registry_lock();
        let rendered = vec![
            SourceHashEvent::Rendered("echo-me".to_owned()),
            SourceHashEvent::Rendered("later-synthetic".to_owned()),
        ];
        assert!(compute_events_source_hash(&rendered).is_ok());
        let mapping = vec![SourceHashEvent::Mapping(EventMapping::new(vec![(
            "id".to_owned(),
            EventField::Str("evt-a".to_owned()),
        )]))];
        assert!(compute_events_source_hash(&mapping).is_ok());
        let session = vec![SourceHashEvent::Session(Box::new(SessionEvent::new(
            "evt-synthetic",
            None,
            0,
            "2024-02-29T00:00:00Z",
            "assistant",
            "message",
        )))];
        assert!(compute_events_source_hash(&session).is_ok());

        let unrendered = vec![SourceHashEvent::Unrenderable];
        let findings = [marker_finding()];
        let pairs = [
            ("same-synthetic-hash", "same-synthetic-hash"),
            ("plan-synthetic-hash", "caller-synthetic-hash"),
        ];
        let direct = compute_events_source_hash(&unrendered).expect_err("unrenderable");
        for (plan_hash, caller) in pairs {
            let supplied = supplied_plan(plan_hash, "strict", "conservative");
            let err = vet(&supplied, &findings, &unrendered, caller, true, "canonical");
            assert_eq!(err, VetPlanError::SourceHash(direct.clone()));
            assert_eq!(err.to_string(), PYTHON_STR_UNREPRESENTABLE);
            let source = err.source().expect("source");
            assert_eq!(source.downcast_ref::<SourceHashError>(), Some(&direct));
            assert!(source.downcast_ref::<PlanError>().is_none());
            assert!(source.downcast_ref::<PlanSourceMismatch>().is_none());
        }
    }

    #[test]
    fn mismatch_display_is_the_pin_sentence_and_plan_is_not_called() {
        let _lock = crate::registry::test_registry_lock();
        let findings = [marker_finding()];
        for (plan_hash, caller) in [
            ("plan-synthetic-hash", "caller-synthetic-hash"),
            ("abc", "ab"),
            ("abc", "zzabczz"),
            ("", "caller-synthetic-hash"),
        ] {
            let supplied = supplied_plan(plan_hash, "neutral", "Aggressive");
            let err = vet(&supplied, &findings, &[], caller, true, "not-a-format");
            let expected = format!(
                "Plan source_hash mismatch: plan '{plan_hash}' matches neither source file SHA-256 ('{caller}') nor the source events hash"
            );
            assert_eq!(err.to_string(), expected);
            let VetPlanError::PlanSourceMismatch(inner) = &err else {
                panic!("expected PlanSourceMismatch, got {err:?}");
            };
            assert_eq!(inner.to_string(), expected);
            assert_eq!(inner.code(), PlanSourceMismatch::DEFAULT_CODE);
            assert_eq!(inner.code(), "PLAN_SOURCE_MISMATCH");
            assert!(!err.to_string().contains("Invalid repair policy"));
            assert!(!err.to_string().contains("events hash ('"));
            let planned = planner_error(&supplied, &findings, &[], true, "not-a-format");
            assert!(matches!(planned, PlanError::Policy(_)));
            assert_eq!(
                planned.to_string(),
                "Invalid repair policy: 'Aggressive'. Must be 'conservative' or 'salvage'"
            );
            assert_ne!(err.to_string(), planned.to_string());
            let source = err.source().expect("source");
            assert_eq!(source.downcast_ref::<PlanSourceMismatch>(), Some(inner));
            assert!(source.downcast_ref::<PlanError>().is_none());
        }
    }

    #[test]
    fn matching_caller_hash_compares_steps_and_refuses_divergent_plan() {
        let _lock = crate::registry::test_registry_lock();
        let findings = [marker_finding()];
        let supplied = supplied_plan("caller-synthetic-hash", "strict", "conservative");
        let err = vet_plan(
            &supplied,
            &findings,
            &[],
            "caller-synthetic-hash",
            true,
            "canonical",
        )
        .expect_err("step mismatch");
        assert!(matches!(err, VetPlanError::RepairRefused(_)), "{err:?}");
        assert!(err
            .source()
            .expect("source")
            .downcast_ref::<RepairRefused>()
            .is_some());

        let derived = plan(
            &[],
            &[],
            &PlanProfile::str_value("neutral"),
            None,
            &PlanPolicy::str_value("conservative"),
            false,
            None,
        )
        .expect("empty plan");
        vet_plan(&derived, &[], &[], "caller-mismatch", false, "canonical")
            .expect("derived plan matches empty events hash");
    }

    #[test]
    fn matching_events_hash_compares_steps_against_derived_plan() {
        let _lock = crate::registry::test_registry_lock();
        let findings = [marker_finding()];
        let events_hash = compute_events_source_hash(&[]).expect("empty events");
        assert_eq!(events_hash, EMPTY_EVENTS_HASH);
        let supplied = supplied_plan(&events_hash, "neutral", "salvage");
        let err = vet_plan(
            &supplied,
            &findings,
            &[],
            "caller-synthetic-hash",
            false,
            "not-a-format",
        )
        .expect_err("forged step refused");
        assert!(matches!(err, VetPlanError::RepairRefused(_)), "{err:?}");

        let both = supplied_plan(EMPTY_EVENTS_HASH, "neutral", "conservative");
        let both_err = vet_plan(&both, &findings, &[], EMPTY_EVENTS_HASH, true, "canonical")
            .expect_err("forged step refused");
        assert!(matches!(both_err, VetPlanError::RepairRefused(_)));
    }

    #[test]
    fn matching_invalid_policy_is_propagated_and_not_repair_refused() {
        let _lock = crate::registry::test_registry_lock();
        let findings = [marker_finding()];
        let supplied = supplied_plan("caller-synthetic-hash", "neutral", "nope");
        let err = vet(
            &supplied,
            &findings,
            &[],
            "caller-synthetic-hash",
            false,
            "canonical",
        );
        let planned = planner_error(&supplied, &findings, &[], false, "canonical");
        assert_eq!(err, VetPlanError::Plan(planned.clone()));
        assert!(matches!(planned, PlanError::Policy(_)));
        assert_eq!(
            err.to_string(),
            "Invalid repair policy: 'nope'. Must be 'conservative' or 'salvage'"
        );
        assert!(err
            .source()
            .expect("source")
            .downcast_ref::<RepairRefused>()
            .is_none());
        assert_eq!(
            err.source().expect("source").downcast_ref::<PlanError>(),
            Some(&planned)
        );
    }
}
