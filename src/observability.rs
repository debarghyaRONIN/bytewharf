//! Observability & reliability engine: error fingerprinting, SLO/SLI/SLA budget & burn-rate
//! calculations, alert threshold matching, and cross-signal incident root-cause correlation.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static RE_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").expect("digits regex"));
static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        .expect("uuid regex")
});

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SloEvaluation {
    pub current_sli_pct: f64,
    pub error_budget_remaining_pct: f64,
    pub burn_rate: f64,
    pub sla_compliant: bool,
}

/// Normalizes an application exception/error into a deterministic fingerprint for grouping.
pub fn normalize_error_fingerprint(service: &str, error_type: &str, message: &str) -> String {
    let cleaned = RE_UUID.replace_all(message, "<uuid>");
    let cleaned = RE_DIGITS.replace_all(&cleaned, "<n>");
    let first_line = cleaned.lines().next().unwrap_or("").trim();
    let canonical = format!("{service}::{error_type}::{first_line}");
    hex::encode(&Sha256::digest(canonical.as_bytes())[..8])
}

/// Computes current SLI %, error budget remaining %, burn rate, and SLA compliance.
pub fn evaluate_slo(target_pct: f64, good_events: i64, total_events: i64) -> SloEvaluation {
    if total_events <= 0 {
        return SloEvaluation {
            current_sli_pct: 100.0,
            error_budget_remaining_pct: 100.0,
            burn_rate: 0.0,
            sla_compliant: true,
        };
    }
    let good = good_events.clamp(0, total_events) as f64;
    let total = total_events as f64;
    let sli = (good / total) * 100.0;
    let allowed_bad_ratio = ((100.0 - target_pct) / 100.0).max(0.0001);
    let actual_bad_ratio = (total - good) / total;
    let consumed_ratio = actual_bad_ratio / allowed_bad_ratio;
    let remaining_pct = ((1.0 - consumed_ratio) * 100.0).max(0.0);
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    SloEvaluation {
        current_sli_pct: round2(sli),
        error_budget_remaining_pct: round2(remaining_pct),
        burn_rate: round2(consumed_ratio),
        sla_compliant: sli >= target_pct,
    }
}

pub fn evaluate_alert_condition(value: f64, comparator: &str, threshold: f64) -> bool {
    match comparator {
        "gt" => value > threshold,
        "gte" => value >= threshold,
        "lt" => value < threshold,
        "lte" => value <= threshold,
        _ => false,
    }
}

/// Builds an explainable root-cause correlation report across deployments, pipelines, error
/// issues, traces, and firing alerts for an active incident.
pub fn correlate_incident_signals(
    service: &str,
    recent_deployments: &[Value],
    recent_failed_pipelines: &[Value],
    open_errors: &[Value],
    error_spans: &[Value],
    firing_alerts: &[Value],
) -> (Value, Vec<Value>) {
    let mut refs: Vec<Value> = Vec::new();
    let mut causes: Vec<Value> = Vec::new();

    if let Some(dep) = recent_deployments.first() {
        refs.push(json!({ "kind": "deployment", "detail": dep }));
        causes.push(json!({
            "rank": 1,
            "confidence": 0.82,
            "factor": "Recent deployment precedes incident window",
            "signal": dep,
        }));
    }
    if let Some(err) = open_errors.first() {
        refs.push(json!({ "kind": "error_issue", "detail": err }));
        causes.push(json!({
            "rank": causes.len() + 1,
            "confidence": 0.78,
            "factor": "Active recurring/regressed error fingerprint detected",
            "signal": err,
        }));
    }
    if let Some(span) = error_spans.first() {
        refs.push(json!({ "kind": "trace_span", "detail": span }));
        causes.push(json!({
            "rank": causes.len() + 1,
            "confidence": 0.72,
            "factor": "Failing distributed trace span recorded on target service",
            "signal": span,
        }));
    }
    if let Some(pipe) = recent_failed_pipelines.first() {
        refs.push(json!({ "kind": "pipeline_run", "detail": pipe }));
        causes.push(json!({
            "rank": causes.len() + 1,
            "confidence": 0.55,
            "factor": "Recent failing CI pipeline in project",
            "signal": pipe,
        }));
    }
    for alert in firing_alerts.iter().take(3) {
        refs.push(json!({ "kind": "alert", "detail": alert }));
    }

    let recommendation = if !recent_deployments.is_empty() {
        format!(
            "Consider rolling back recent deployment on '{service}' and inspecting trace spans."
        )
    } else if !open_errors.is_empty() {
        format!("Inspect top regressed error fingerprint on '{service}' and review recent commits.")
    } else {
        format!("Verify health probes, logs, and upstream dependencies for '{service}'.")
    };

    let summary = json!({
        "service": service,
        "probableCauses": causes,
        "recommendation": recommendation,
        "signalsCorrelated": refs.len(),
    });
    (summary, refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_errors_and_computes_slo_budgets() {
        let fp1 = normalize_error_fingerprint(
            "checkout",
            "TimeoutError",
            "Connection 550e8400-e29b-41d4-a716-446655440000 failed after 5012ms",
        );
        let fp2 = normalize_error_fingerprint(
            "checkout",
            "TimeoutError",
            "Connection 11111111-2222-3333-4444-555555555555 failed after 9981ms",
        );
        assert_eq!(fp1, fp2);

        // 99.9% SLO -> allowed bad 0.1%. 1 bad out of 1000 = 0.1% bad -> 0% budget left, compliant
        let exact = evaluate_slo(99.9, 999, 1000);
        assert!(exact.sla_compliant);
        assert_eq!(exact.current_sli_pct, 99.9);
        assert_eq!(exact.error_budget_remaining_pct, 0.0);

        // 99.5% when SLO is 99.9% -> non-compliant, burn rate = 5.0x
        let burned = evaluate_slo(99.9, 995, 1000);
        assert!(!burned.sla_compliant);
        assert_eq!(burned.burn_rate, 5.0);
        assert!(evaluate_alert_condition(burned.burn_rate, "gt", 2.0));
    }

    #[test]
    fn correlates_incident_root_cause_across_signals() {
        let (summary, refs) = correlate_incident_signals(
            "payments-api",
            &[json!({ "id": 10, "release": "v2.4.1" })],
            &[json!({ "id": 44, "status": "failed" })],
            &[json!({ "fingerprint": "abc", "errorType": "DbPoolExhausted" })],
            &[json!({ "traceId": "tr-1", "durationMs": 5002 })],
            &[json!({ "alertId": 9, "metric": "error_rate" })],
        );
        assert_eq!(summary["signalsCorrelated"], 5);
        assert_eq!(refs.len(), 5);
        assert!(summary["probableCauses"].as_array().unwrap().len() >= 3);
    }
}
