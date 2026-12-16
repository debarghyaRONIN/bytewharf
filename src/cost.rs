//! FinOps & AI cost management engine: multi-cloud & Kubernetes allocation, LLM token cost
//! pricing, statistical anomaly detection, budget burn forecasting, and idle optimization.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnomalyCheck {
    pub is_anomaly: bool,
    pub expected_usd: f64,
    pub deviation_pct: f64,
}

/// Estimates USD cost for an LLM call from model name + prompt/completion token counts when an
/// explicit `costUsd` is omitted.
pub fn estimate_llm_cost_usd(
    model: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
    gpu_hours: f64,
) -> f64 {
    let lower = model.to_ascii_lowercase();
    let (in_per_1k, out_per_1k) = if lower.contains("opus") || lower.contains("gpt-4") {
        (0.015, 0.060)
    } else if lower.contains("sonnet") || lower.contains("pro") {
        (0.003, 0.015)
    } else if lower.contains("haiku") || lower.contains("flash") || lower.contains("mini") {
        (0.0005, 0.0015)
    } else {
        (0.002, 0.006)
    };
    let token_cost = (prompt_tokens.max(0) as f64 / 1000.0) * in_per_1k
        + (completion_tokens.max(0) as f64 / 1000.0) * out_per_1k;
    let gpu_cost = gpu_hours.max(0.0) * 2.50;
    ((token_cost + gpu_cost) * 10000.0).round() / 10000.0
}

/// Detects cost spikes (> 50% above historical baseline AND > $10 delta).
pub fn detect_cost_anomaly(baseline_amounts: &[f64], actual_usd: f64) -> AnomalyCheck {
    if baseline_amounts.is_empty() {
        return AnomalyCheck {
            is_anomaly: false,
            expected_usd: actual_usd,
            deviation_pct: 0.0,
        };
    }
    let mean = baseline_amounts.iter().sum::<f64>() / baseline_amounts.len() as f64;
    let expected = (mean.max(0.01) * 100.0).round() / 100.0;
    let deviation_pct = (((actual_usd - expected) / expected) * 10000.0).round() / 100.0;
    let is_anomaly = deviation_pct >= 50.0 && (actual_usd - expected) >= 10.0;
    AnomalyCheck {
        is_anomaly,
        expected_usd: expected,
        deviation_pct,
    }
}

/// Evaluates monthly budget forecast given spend so far and elapsed days of month (`1..=30`).
pub fn forecast_monthly_spend(current_spend_usd: f64, day_of_month: i64) -> f64 {
    let day = day_of_month.clamp(1, 30) as f64;
    let projected = (current_spend_usd / day) * 30.0;
    (projected * 100.0).round() / 100.0
}

/// Recommends optimization actions for low-utilization or idle resources.
pub fn recommend_for_utilization(
    provider: &str,
    resource_id: &str,
    amount_usd: f64,
    cpu_pct: f64,
    memory_pct: f64,
) -> Option<(&'static str, String, f64)> {
    if cpu_pct < 5.0 && memory_pct < 10.0 && amount_usd >= 5.0 {
        let save = (amount_usd * 0.9 * 100.0).round() / 100.0;
        return Some((
            "idle_shutdown",
            format!(
                "Idle {provider} resource '{resource_id}' (CPU {cpu_pct:.1}%, Mem {memory_pct:.1}%): schedule automated shutdown."
            ),
            save,
        ));
    }
    if cpu_pct < 20.0 && memory_pct < 25.0 && amount_usd >= 20.0 {
        let save = (amount_usd * 0.45 * 100.0).round() / 100.0;
        let kind = if provider == "kubernetes" {
            "k8s_limit_trim"
        } else {
            "rightsizing"
        };
        return Some((
            kind,
            format!(
                "Over-provisioned {provider} resource '{resource_id}' (CPU {cpu_pct:.1}%, Mem {memory_pct:.1}%): downsize allocation."
            ),
            save,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_llm_costs_forecasts_and_anomalies() {
        let c = estimate_llm_cost_usd("claude-3-5-sonnet", 10_000, 2_000, 0.0);
        assert!((c - 0.06).abs() < 0.001);

        let anom = detect_cost_anomaly(&[40.0, 42.0, 38.0], 110.0);
        assert!(anom.is_anomaly);
        assert!(anom.deviation_pct > 150.0);

        let fc = forecast_monthly_spend(500.0, 10);
        assert_eq!(fc, 1500.0);

        let rec = recommend_for_utilization("aws", "i-idle-01", 120.0, 1.5, 4.0);
        assert!(rec.is_some());
        assert_eq!(rec.unwrap().0, "idle_shutdown");
    }
}
