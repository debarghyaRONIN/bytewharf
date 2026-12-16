//! Scale & resilience engine: horizontal autoscaling solver, region-aware distributed task
//! routing, and enterprise compliance control evaluator.

use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct NodeLoad {
    pub node_id: String,
    pub region: String,
    pub healthy: bool,
    pub active_tasks: i64,
    pub capacity: i64,
}

/// Computes target replica count given queue depth and utilization thresholds.
pub fn compute_autoscaling_desired(
    min_replicas: i64,
    max_replicas: i64,
    current: i64,
    queued_tasks: i64,
    target_queue_ratio: f64,
) -> (i64, &'static str) {
    let ratio = target_queue_ratio.max(0.5);
    let needed = ((queued_tasks as f64) / ratio).ceil() as i64;
    let bounded = needed.clamp(min_replicas.max(1), max_replicas.max(min_replicas));
    let reason = if bounded > current {
        "scale_out"
    } else if bounded < current {
        "scale_in"
    } else {
        "steady"
    };
    (bounded, reason)
}

/// Picks the least-loaded healthy worker preferring `preferred_region`.
pub fn select_distributed_node(
    nodes: &[NodeLoad],
    preferred_region: Option<&str>,
) -> Option<String> {
    let mut candidates: Vec<&NodeLoad> = nodes
        .iter()
        .filter(|n| n.healthy && n.active_tasks < n.capacity)
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by_key(|n| {
        let region_penalty = match preferred_region {
            Some(pref) if !pref.is_empty() && n.region == pref => 0i64,
            _ => 1000i64,
        };
        let load_pct = if n.capacity > 0 {
            (n.active_tasks * 100) / n.capacity
        } else {
            100
        };
        (region_penalty, load_pct, n.active_tasks)
    });
    Some(candidates[0].node_id.clone())
}

pub fn evaluate_enterprise_compliance(
    framework: &str,
    healthy_nodes: i64,
    has_leader: bool,
    regions_count: i64,
    dr_drills_passed: i64,
    backups_count: i64,
    audit_chain_ok: bool,
) -> (String, f64, Vec<Value>) {
    let controls = vec![
        json!({
            "id": "HA-01",
            "title": "High Availability Control Plane & Active Leader",
            "passed": has_leader && healthy_nodes >= 1,
            "evidence": format!("healthyNodes={healthy_nodes}, activeLeader={has_leader}"),
        }),
        json!({
            "id": "DR-01",
            "title": "Multi-Region Replication & Failover Readiness",
            "passed": regions_count >= 2 && dr_drills_passed >= 1,
            "evidence": format!("regions={regions_count}, passedDrills={dr_drills_passed}"),
        }),
        json!({
            "id": "BKP-01",
            "title": "Verified Point-in-Time Backups Present",
            "passed": backups_count >= 1,
            "evidence": format!("backups={backups_count}"),
        }),
        json!({
            "id": "AUD-01",
            "title": "Immutable Tamper-Evident Audit Chain Integrity",
            "passed": audit_chain_ok,
            "evidence": format!("chainVerified={audit_chain_ok}, framework={framework}"),
        }),
    ];
    let passed = controls
        .iter()
        .filter(|c| c["passed"].as_bool().unwrap_or(false))
        .count();
    let total = controls.len();
    let score = ((passed as f64 / total as f64) * 10000.0).round() / 100.0;
    let status = if passed == total {
        "compliant"
    } else if passed >= 2 {
        "partial"
    } else {
        "non_compliant"
    };
    (status.into(), score, controls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_routes_and_evaluates_compliance() {
        let (desired, reason) = compute_autoscaling_desired(1, 8, 2, 11, 2.0);
        assert_eq!(desired, 6);
        assert_eq!(reason, "scale_out");

        let nodes = vec![
            NodeLoad {
                node_id: "eu-1".into(),
                region: "eu-west-1".into(),
                healthy: true,
                active_tasks: 1,
                capacity: 10,
            },
            NodeLoad {
                node_id: "us-1".into(),
                region: "us-east-1".into(),
                healthy: true,
                active_tasks: 4,
                capacity: 10,
            },
        ];
        assert_eq!(
            select_distributed_node(&nodes, Some("us-east-1")).as_deref(),
            Some("us-1")
        );

        let (st, score, _) = evaluate_enterprise_compliance("soc2", 2, true, 2, 1, 1, true);
        assert_eq!(st, "compliant");
        assert_eq!(score, 100.0);
    }
}
