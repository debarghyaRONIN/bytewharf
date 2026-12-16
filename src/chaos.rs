//! Chaos engineering engine: fault catalog & manifest generation, blast-radius guardrails,
//! steady-state hypothesis validation, automated rollback evaluation, and resilience scoring.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastPolicyConfig {
    pub max_blast_radius_pct: i64,
    pub max_affected_targets: i64,
    pub block_production_without_approval: bool,
    pub require_steady_state_hypothesis: bool,
}

impl Default for BlastPolicyConfig {
    fn default() -> Self {
        Self {
            max_blast_radius_pct: 25,
            max_affected_targets: 3,
            block_production_without_approval: true,
            require_steady_state_hypothesis: true,
        }
    }
}

pub fn validate_target_and_fault(target_kind: &str, fault_type: &str) -> Result<(), String> {
    let ok = match target_kind {
        "kubernetes" => matches!(
            fault_type,
            "pod_kill" | "pod_network_delay" | "container_kill" | "node_drain"
        ),
        "infrastructure" => matches!(
            fault_type,
            "disk_fill" | "host_reboot" | "zone_outage" | "clock_skew"
        ),
        "network" => matches!(
            fault_type,
            "network_latency" | "packet_loss" | "dns_block" | "egress_blackhole"
        ),
        "compute" => matches!(fault_type, "cpu_stress" | "memory_stress" | "io_stress"),
        "service" => matches!(
            fault_type,
            "service_503" | "dependency_drop" | "rate_limit_throttle"
        ),
        other => return Err(format!("unsupported targetKind '{other}'")),
    };
    if !ok {
        return Err(format!(
            "faultType '{fault_type}' is invalid for targetKind '{target_kind}'"
        ));
    }
    Ok(())
}

/// Checks blast-radius guardrails before fault injection.
pub fn check_blast_radius(
    policy: &BlastPolicyConfig,
    environment_name: &str,
    blast_radius_pct: i64,
    max_affected_targets: i64,
    hypothesis: &Value,
    approved: bool,
) -> Result<(), String> {
    if blast_radius_pct <= 0 || blast_radius_pct > 100 {
        return Err("blastRadiusPct must be between 1 and 100".into());
    }
    if blast_radius_pct > policy.max_blast_radius_pct {
        return Err(format!(
            "blast radius {}% exceeds policy limit {}%",
            blast_radius_pct, policy.max_blast_radius_pct
        ));
    }
    if max_affected_targets <= 0 || max_affected_targets > policy.max_affected_targets {
        return Err(format!(
            "maxAffectedTargets {} exceeds policy limit {}",
            max_affected_targets, policy.max_affected_targets
        ));
    }
    let env_lower = environment_name.trim().to_ascii_lowercase();
    if policy.block_production_without_approval
        && (env_lower == "prod" || env_lower == "production")
        && !approved
    {
        return Err("production chaos requires explicit approval (approved: true)".into());
    }
    if policy.require_steady_state_hypothesis {
        let has_probe = hypothesis
            .get("probeUrl")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
            || hypothesis.get("maxErrorRatePct").is_some()
            || hypothesis.get("maxLatencyMs").is_some()
            || hypothesis.get("minAvailabilityPct").is_some();
        if !has_probe {
            return Err(
                "blast policy requires a steady-state hypothesis threshold or probeUrl".into(),
            );
        }
    }
    Ok(())
}

/// Evaluates observed metrics against a steady-state hypothesis.
pub fn evaluate_steady_state_metrics(
    hypothesis: &Value,
    http_status: Option<u16>,
    latency_ms: i64,
    error_rate_pct: f64,
    availability_pct: f64,
) -> Result<(), String> {
    if let Some(exp_status) = hypothesis.get("expectedStatus").and_then(|v| v.as_u64())
        && let Some(actual) = http_status
        && actual as u64 != exp_status
    {
        return Err(format!(
            "steady-state probe expected HTTP {exp_status}, got {actual}"
        ));
    }
    if let Some(max_lat) = hypothesis.get("maxLatencyMs").and_then(|v| v.as_i64())
        && latency_ms > max_lat
    {
        return Err(format!(
            "steady-state latency {latency_ms}ms exceeded maxLatencyMs {max_lat}ms"
        ));
    }
    if let Some(max_err) = hypothesis.get("maxErrorRatePct").and_then(|v| v.as_f64())
        && error_rate_pct > max_err
    {
        return Err(format!(
            "steady-state errorRatePct {error_rate_pct:.2}% exceeded maxErrorRatePct {max_err:.2}%"
        ));
    }
    if let Some(min_avail) = hypothesis
        .get("minAvailabilityPct")
        .and_then(|v| v.as_f64())
        && availability_pct < min_avail
    {
        return Err(format!(
            "steady-state availabilityPct {availability_pct:.2}% fell below {min_avail:.2}%"
        ));
    }
    Ok(())
}

/// Generates actionable fault injection commands / manifests and deterministic rollback actions.
pub fn build_fault_plan(
    target_kind: &str,
    fault_type: &str,
    selector: &Value,
    params: &Value,
) -> Value {
    let ns = selector
        .get("namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let label = selector
        .get("labelSelector")
        .and_then(|v| v.as_str())
        .unwrap_or("app=target");
    let duration_sec = params
        .get("durationSec")
        .and_then(|v| v.as_i64())
        .unwrap_or(60)
        .clamp(5, 3600);

    match (target_kind, fault_type) {
        ("kubernetes", "pod_kill" | "container_kill" | "node_drain" | "pod_network_delay") => {
            json!({
                "driver": "kubernetes-chaos",
                "namespace": ns,
                "selector": label,
                "action": fault_type,
                "durationSec": duration_sec,
                "injectCmd": format!("kubectl -n {ns} label/inject {fault_type} -l {label} --duration={duration_sec}s"),
                "rollbackCmd": format!("kubectl -n {ns} delete chaos/{fault_type} -l {label} --ignore-not-found"),
            })
        }
        ("network", "network_latency" | "packet_loss" | "dns_block" | "egress_blackhole") => {
            let latency_ms = params
                .get("latencyMs")
                .and_then(|v| v.as_i64())
                .unwrap_or(250);
            let loss_pct = params
                .get("lossPct")
                .and_then(|v| v.as_f64())
                .unwrap_or(10.0);
            json!({
                "driver": "tc-netem",
                "action": fault_type,
                "latencyMs": latency_ms,
                "lossPct": loss_pct,
                "durationSec": duration_sec,
                "injectCmd": format!("tc qdisc add dev eth0 root netem delay {latency_ms}ms loss {loss_pct}%"),
                "rollbackCmd": "tc qdisc del dev eth0 root || true",
            })
        }
        ("compute", "cpu_stress" | "memory_stress" | "io_stress") => {
            let workers = params
                .get("cpuWorkers")
                .and_then(|v| v.as_i64())
                .unwrap_or(2);
            let mem_mb = params
                .get("memoryMb")
                .and_then(|v| v.as_i64())
                .unwrap_or(512);
            json!({
                "driver": "stress-ng",
                "action": fault_type,
                "cpuWorkers": workers,
                "memoryMb": mem_mb,
                "durationSec": duration_sec,
                "injectCmd": format!("stress-ng --cpu {workers} --vm 1 --vm-bytes {mem_mb}M --timeout {duration_sec}s"),
                "rollbackCmd": "pkill -TERM stress-ng || true",
            })
        }
        _ => json!({
            "driver": format!("{target_kind}-fault-injector"),
            "action": fault_type,
            "durationSec": duration_sec,
            "injectCmd": format!("chaos-agent inject --kind={target_kind} --fault={fault_type} --ttl={duration_sec}s"),
            "rollbackCmd": format!("chaos-agent revert --kind={target_kind} --fault={fault_type}"),
        }),
    }
}

pub fn compute_resilience_score(
    pre_ok: bool,
    during_ok: bool,
    post_ok: bool,
    rollback_triggered: bool,
    error_rate_pct: f64,
) -> (f64, &'static str) {
    let mut score: f64 = 100.0;
    if !pre_ok {
        score -= 20.0;
    }
    if !during_ok {
        score -= 25.0;
    }
    if !post_ok {
        score -= 40.0;
    }
    if rollback_triggered {
        score -= 10.0;
    }
    score -= (error_rate_pct * 0.5).min(20.0);
    let clamped = (score.clamp(0.0, 100.0) * 100.0).round() / 100.0;
    let grade = match clamped {
        s if s >= 90.0 => "A",
        s if s >= 80.0 => "B",
        s if s >= 70.0 => "C",
        s if s >= 60.0 => "D",
        _ => "F",
    };
    (clamped, grade)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_blast_radius_and_production_guardrails() {
        let policy = BlastPolicyConfig::default();
        let hyp = json!({ "maxErrorRatePct": 1.0 });

        assert!(check_blast_radius(&policy, "staging", 15, 2, &hyp, false).is_ok());
        assert!(check_blast_radius(&policy, "staging", 50, 2, &hyp, false).is_err());
        assert!(check_blast_radius(&policy, "staging", 10, 5, &hyp, false).is_err());
        assert!(check_blast_radius(&policy, "production", 10, 1, &hyp, false).is_err());
        assert!(check_blast_radius(&policy, "production", 10, 1, &hyp, true).is_ok());
        assert!(check_blast_radius(&policy, "staging", 10, 1, &json!({}), false).is_err());
    }

    #[test]
    fn evaluates_steady_state_and_scores_resilience() {
        let hyp = json!({ "expectedStatus": 200, "maxLatencyMs": 300, "maxErrorRatePct": 2.0 });
        assert!(evaluate_steady_state_metrics(&hyp, Some(200), 120, 0.5, 99.9).is_ok());
        assert!(evaluate_steady_state_metrics(&hyp, Some(503), 120, 5.0, 95.0).is_err());
        assert!(evaluate_steady_state_metrics(&hyp, Some(200), 450, 0.1, 100.0).is_err());

        let (s_ok, g_ok) = compute_resilience_score(true, true, true, false, 0.0);
        assert_eq!((s_ok, g_ok), (100.0, "A"));
        let (s_fail, g_fail) = compute_resilience_score(true, false, false, true, 10.0);
        assert!(s_fail < 50.0);
        assert_eq!(g_fail, "F");
    }
}
