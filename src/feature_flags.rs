//! Pure-Rust Phase 25 Feature Flag Evaluation Engine & A/B Experiment Statistical Analyzer.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Variation {
    pub name: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SegmentRule {
    pub attribute: String,
    pub op: String, // "eq" | "in" | "not_in" | "contains" | "starts_with"
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetingRule {
    #[serde(default)]
    pub segment_key: String,
    #[serde(default)]
    pub clauses: Vec<SegmentRule>,
    pub variation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTarget {
    pub variation: String,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutWeight {
    pub variation: String,
    /// Weight in basis points out of 100_000 (or 0..=100 normalized cleanly).
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalContext {
    pub user_key: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalResult {
    pub flag_key: String,
    pub variation: String,
    pub value: Value,
    pub reason: String,
    pub bucket: u32,
}

/// Consistent deterministic hash bucket `0..10_000` for percentage rollouts (`0.00%..99.99%`).
pub fn consistent_bucket(flag_key: &str, user_key: &str) -> u32 {
    let mut h = Sha256::new();
    h.update(flag_key.as_bytes());
    h.update(b":");
    h.update(user_key.as_bytes());
    let digest = h.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    num % 10_000
}

pub fn rule_matches(rule: &SegmentRule, ctx: &EvalContext) -> bool {
    let val = if rule.attribute == "key" || rule.attribute == "userKey" {
        ctx.user_key.as_str()
    } else {
        ctx.attributes
            .get(&rule.attribute)
            .map(String::as_str)
            .unwrap_or("")
    };
    match rule.op.as_str() {
        "eq" => rule.values.iter().any(|v| v == val),
        "in" => rule.values.iter().any(|v| v == val),
        "not_in" => !rule.values.iter().any(|v| v == val),
        "contains" => !val.is_empty() && rule.values.iter().any(|v| val.contains(v)),
        "starts_with" => !val.is_empty() && rule.values.iter().any(|v| val.starts_with(v)),
        _ => false,
    }
}

pub fn segment_matches(
    included: &[String],
    excluded: &[String],
    rules: &[SegmentRule],
    ctx: &EvalContext,
) -> bool {
    if excluded.iter().any(|u| u == &ctx.user_key) {
        return false;
    }
    if included.iter().any(|u| u == &ctx.user_key) {
        return true;
    }
    !rules.is_empty() && rules.iter().all(|r| rule_matches(r, ctx))
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub fn evaluate_flag(
    flag_key: &str,
    variations: &[Variation],
    enabled: bool,
    off_variation: &str,
    targets: &[UserTarget],
    rules: &[TargetingRule],
    fallthrough: &Value,
    segments: &BTreeMap<String, (Vec<String>, Vec<String>, Vec<SegmentRule>)>,
    ctx: &EvalContext,
) -> EvalResult {
    let val_of = |name: &str| -> Value {
        variations
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.value.clone())
            .unwrap_or(Value::Null)
    };
    let bucket = consistent_bucket(flag_key, &ctx.user_key);

    if !enabled {
        return EvalResult {
            flag_key: flag_key.to_string(),
            variation: off_variation.to_string(),
            value: val_of(off_variation),
            reason: "OFF".into(),
            bucket,
        };
    }

    for t in targets {
        if t.users.iter().any(|u| u == &ctx.user_key) {
            return EvalResult {
                flag_key: flag_key.to_string(),
                variation: t.variation.clone(),
                value: val_of(&t.variation),
                reason: "TARGET_MATCH".into(),
                bucket,
            };
        }
    }

    for r in rules {
        let seg_ok = if !r.segment_key.is_empty() {
            segments
                .get(&r.segment_key)
                .is_some_and(|(inc, exc, srules)| segment_matches(inc, exc, srules, ctx))
        } else {
            !r.clauses.is_empty() && r.clauses.iter().all(|c| rule_matches(c, ctx))
        };
        if seg_ok {
            return EvalResult {
                flag_key: flag_key.to_string(),
                variation: r.variation.clone(),
                value: val_of(&r.variation),
                reason: "RULE_MATCH".into(),
                bucket,
            };
        }
    }

    if let Some(rollout) = fallthrough.get("rollout").and_then(|v| v.as_array()) {
        let mut cum = 0.0f64;
        let pct_bucket = (bucket as f64) / 100.0; // 0.00..99.99
        for item in rollout {
            let var_name = item
                .get("variation")
                .and_then(|v| v.as_str())
                .unwrap_or(off_variation);
            let weight = item.get("weight").and_then(|v| v.as_f64()).unwrap_or(0.0);
            cum += weight;
            if pct_bucket < cum {
                return EvalResult {
                    flag_key: flag_key.to_string(),
                    variation: var_name.to_string(),
                    value: val_of(var_name),
                    reason: "ROLLOUT".into(),
                    bucket,
                };
            }
        }
    }

    let ft_var = fallthrough
        .get("variation")
        .and_then(|v| v.as_str())
        .unwrap_or(off_variation);
    EvalResult {
        flag_key: flag_key.to_string(),
        variation: ft_var.to_string(),
        value: val_of(ft_var),
        reason: "FALLTHROUGH".into(),
        bucket,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VariantMetrics {
    pub variation: String,
    pub exposures: i64,
    pub conversions: i64,
    pub conversion_rate_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentComparison {
    pub control: VariantMetrics,
    pub treatment: VariantMetrics,
    pub relative_uplift_pct: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub statistically_significant: bool,
    pub recommended_winner: Option<String>,
}

/// Approximation to normal CDF tail via Abramowitz & Stegun erfc approximation.
fn two_tailed_p_value(z: f64) -> f64 {
    let x = z.abs() / std::f64::consts::SQRT_2;
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let poly = t
        * (0.254829592
            + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let erfc = poly * (-x * x).exp();
    erfc.clamp(0.0, 1.0)
}

pub fn compare_experiment(
    control_var: &str,
    ctrl_exp: i64,
    ctrl_conv: i64,
    treat_var: &str,
    treat_exp: i64,
    treat_conv: i64,
) -> ExperimentComparison {
    let p1 = if ctrl_exp > 0 {
        (ctrl_conv as f64 / ctrl_exp as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let p2 = if treat_exp > 0 {
        (treat_conv as f64 / treat_exp as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let uplift = if p1 > 0.0 {
        ((p2 - p1) / p1) * 100.0
    } else if p2 > 0.0 {
        100.0
    } else {
        0.0
    };
    let z = if ctrl_exp > 0 && treat_exp > 0 {
        let p_pool = ((ctrl_conv + treat_conv) as f64) / ((ctrl_exp + treat_exp) as f64);
        let se =
            (p_pool * (1.0 - p_pool) * (1.0 / (ctrl_exp as f64) + 1.0 / (treat_exp as f64))).sqrt();
        if se > 1e-12 { (p2 - p1) / se } else { 0.0 }
    } else {
        0.0
    };
    let p_val = two_tailed_p_value(z);
    let sig = ctrl_exp >= 20 && treat_exp >= 20 && p_val < 0.05;
    let winner = if sig {
        if p2 > p1 {
            Some(treat_var.to_string())
        } else {
            Some(control_var.to_string())
        }
    } else {
        None
    };
    let _ = json!(null);
    ExperimentComparison {
        control: VariantMetrics {
            variation: control_var.to_string(),
            exposures: ctrl_exp,
            conversions: ctrl_conv,
            conversion_rate_pct: (p1 * 10_000.0).round() / 100.0,
        },
        treatment: VariantMetrics {
            variation: treat_var.to_string(),
            exposures: treat_exp,
            conversions: treat_conv,
            conversion_rate_pct: (p2 * 10_000.0).round() / 100.0,
        },
        relative_uplift_pct: (uplift * 100.0).round() / 100.0,
        z_score: (z * 1000.0).round() / 1000.0,
        p_value: (p_val * 10_000.0).round() / 10_000.0,
        statistically_significant: sig,
        recommended_winner: winner,
    }
}
