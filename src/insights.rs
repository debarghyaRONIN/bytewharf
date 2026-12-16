//! Engineering insights & DORA metrics engine: Elite/High/Medium/Low DORA classification,
//! latency percentiles, bottleneck identification, KPI evaluation, and report generation.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoraMetrics {
    pub deployments_total: i64,
    pub deployment_frequency_per_day: f64,
    pub lead_time_for_changes_hours: f64,
    pub change_failure_rate_pct: f64,
    pub mttr_hours: f64,
    pub dora_tier: String,
    pub window_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BottleneckFinding {
    pub area: String,
    pub target: String,
    pub severity: String,
    pub detail: String,
    pub recommendation: String,
}

/// Computes percentile (`0.0..=1.0`) over unsorted durations.
pub fn percentile_ms(samples: &[i64], p: f64) -> i64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx]
}

/// Classifies DORA performance (`Elite`, `High`, `Medium`, `Low`) per standard DORA benchmarks.
pub fn classify_dora_tier(
    deploy_freq_per_day: f64,
    lead_time_hours: f64,
    change_failure_pct: f64,
    mttr_hours: f64,
) -> &'static str {
    if deploy_freq_per_day >= 1.0
        && lead_time_hours <= 24.0
        && change_failure_pct <= 15.0
        && mttr_hours <= 1.0
    {
        "Elite"
    } else if deploy_freq_per_day >= 0.14
        && lead_time_hours <= 168.0
        && change_failure_pct <= 20.0
        && mttr_hours <= 24.0
    {
        "High"
    } else if deploy_freq_per_day >= 0.03 && lead_time_hours <= 720.0 && change_failure_pct <= 30.0
    {
        "Medium"
    } else {
        "Low"
    }
}

/// Ranks bottlenecks across CI build durations, deployment failures, and PR review turnaround.
pub fn identify_bottlenecks(
    slow_jobs: &[(String, i64, f64)], // (job_name, avg_ms, fail_pct)
    avg_pr_cycle_hours: f64,
    change_failure_pct: f64,
) -> Vec<BottleneckFinding> {
    let mut out = Vec::new();
    for (job, avg_ms, fail_pct) in slow_jobs {
        if *avg_ms >= 120_000 || *fail_pct >= 25.0 {
            out.push(BottleneckFinding {
                area: "pipeline_stage".into(),
                target: job.clone(),
                severity: if *fail_pct >= 40.0 || *avg_ms >= 300_000 {
                    "high".into()
                } else {
                    "medium".into()
                },
                detail: format!("avg duration {}s, failure rate {:.1}%", avg_ms / 1000, fail_pct),
                recommendation: format!(
                    "Enable caching/parallel matrix execution or quarantine flaky steps in job '{job}'."
                ),
            });
        }
    }
    if avg_pr_cycle_hours > 48.0 {
        out.push(BottleneckFinding {
            area: "code_review".into(),
            target: "pull_requests".into(),
            severity: "high".into(),
            detail: format!("Average PR merge cycle time is {avg_pr_cycle_hours:.1}h"),
            recommendation: "Enforce smaller PR diffs and automated CODEOWNERS review routing."
                .into(),
        });
    }
    if change_failure_pct > 20.0 {
        out.push(BottleneckFinding {
            area: "deployment_quality".into(),
            target: "deployments".into(),
            severity: "high".into(),
            detail: format!("Change failure rate is {change_failure_pct:.1}% (>20% threshold)"),
            recommendation:
                "Adopt canary/blue-green verification gates and pre-deploy smoke tests.".into(),
        });
    }
    out
}

pub fn render_insight_markdown(title: &str, dora: &DoraMetrics, summary: &Value) -> String {
    format!(
        "# {title}\n\n\
         - **DORA Tier:** {}\n\
         - **Deploy Frequency:** {:.2}/day ({} total in {}d)\n\
         - **Lead Time for Changes:** {:.2} hours\n\
         - **Change Failure Rate:** {:.2}%\n\
         - **MTTR:** {:.2} hours\n\
         - **Pipeline Success Rate:** {}%\n",
        dora.dora_tier,
        dora.deployment_frequency_per_day,
        dora.deployments_total,
        dora.window_days,
        dora.lead_time_for_changes_hours,
        dora.change_failure_rate_pct,
        dora.mttr_hours,
        summary["pipelineSuccessPct"].as_f64().unwrap_or(100.0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_dora_tiers_and_bottlenecks() {
        assert_eq!(classify_dora_tier(2.5, 4.0, 5.0, 0.5), "Elite");
        assert_eq!(classify_dora_tier(0.25, 48.0, 12.0, 6.0), "High");
        assert_eq!(classify_dora_tier(0.05, 300.0, 22.0, 48.0), "Medium");
        assert_eq!(classify_dora_tier(0.01, 900.0, 45.0, 100.0), "Low");

        assert_eq!(percentile_ms(&[100, 500, 200, 300, 400], 0.5), 300);
        let bn = identify_bottlenecks(&[("e2e-suite".into(), 360_000, 35.0)], 60.0, 25.0);
        assert_eq!(bn.len(), 3);
    }
}
