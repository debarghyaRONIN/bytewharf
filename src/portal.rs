//! Internal developer portal engine: golden-path scaffold rendering, dependency graph
//! impact/cycle traversal, and automated service scorecard + engineering standards checks.

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityCheckFacts {
    pub has_owner: bool,
    pub has_docs: bool,
    pub has_endpoint: bool,
    pub has_repo: bool,
    pub has_slo: bool,
    pub open_critical_or_high_vulns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScorecardRuleInput {
    pub name: String,
    pub category: String,
    pub check_kind: String,
    pub weight: i64,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScorecardEvaluation {
    pub score_pct: f64,
    pub level: String,
    pub standards_passed: bool,
    pub results: Vec<Value>,
}

/// Renders template parameters (`{{key}}`) into scaffolded manifest, pipeline YAML, and README.
pub fn render_golden_path(template_slug: &str, blueprint: &Value, params: &Value) -> Value {
    let mut name = params
        .get("serviceName")
        .or_else(|| params.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(template_slug)
        .to_string();
    let owner = params
        .get("ownerTeam")
        .and_then(|v| v.as_str())
        .unwrap_or("platform-eng");
    let env_name = params
        .get("environment")
        .and_then(|v| v.as_str())
        .unwrap_or("staging");

    let mut pipeline_yaml = blueprint
        .get("pipelineYaml")
        .and_then(|v| v.as_str())
        .unwrap_or("version: 1\njobs:\n  test:\n    run: cargo test\n")
        .to_string();
    let mut readme = blueprint
        .get("readmeTemplate")
        .and_then(|v| v.as_str())
        .unwrap_or("# {{serviceName}}\nOwned by {{ownerTeam}} ({{environment}}).\n")
        .to_string();

    if let Some(obj) = params.as_object() {
        for (k, v) in obj {
            let val_s = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            let needle = format!("{{{{{k}}}}}");
            pipeline_yaml = pipeline_yaml.replace(&needle, &val_s);
            readme = readme.replace(&needle, &val_s);
            name = name.replace(&needle, &val_s);
        }
    }
    pipeline_yaml = pipeline_yaml
        .replace("{{serviceName}}", &name)
        .replace("{{ownerTeam}}", owner)
        .replace("{{environment}}", env_name);
    readme = readme
        .replace("{{serviceName}}", &name)
        .replace("{{ownerTeam}}", owner)
        .replace("{{environment}}", env_name);

    json!({
        "serviceName": name,
        "ownerTeam": owner,
        "environment": env_name,
        "generatedFiles": {
            ".bytewharf/pipeline.yaml": pipeline_yaml,
            "README.md": readme,
        }
    })
}

/// Computes reachable downstream dependencies, upstream dependents, and detects cycles.
pub fn analyze_dependency_graph(entity_id: i64, edges: &[(i64, i64, String)]) -> Value {
    let mut downstream = BTreeSet::new();
    let mut upstream = BTreeSet::new();
    let mut queue = VecDeque::from([entity_id]);
    let mut has_cycle = false;

    while let Some(cur) = queue.pop_front() {
        for (src, dst, _) in edges {
            if *src == cur {
                if *dst == entity_id {
                    has_cycle = true;
                }
                if downstream.insert(*dst) {
                    queue.push_back(*dst);
                }
            }
        }
    }
    let mut up_q = VecDeque::from([entity_id]);
    while let Some(cur) = up_q.pop_front() {
        for (src, dst, _) in edges {
            if *dst == cur && upstream.insert(*src) {
                up_q.push_back(*src);
            }
        }
    }
    json!({
        "entityId": entity_id,
        "downstreamIds": downstream.into_iter().collect::<Vec<_>>(),
        "upstreamIds": upstream.into_iter().collect::<Vec<_>>(),
        "hasCycle": has_cycle,
    })
}

/// Scores a service against engineering standards rules (`gold`, `silver`, `bronze`, `needs_work`).
pub fn evaluate_scorecard(
    facts: &EntityCheckFacts,
    rules: &[ScorecardRuleInput],
) -> ScorecardEvaluation {
    let mut earned = 0i64;
    let mut total = 0i64;
    let mut standards_passed = true;
    let mut results = Vec::new();

    for rule in rules {
        let passed = match rule.check_kind.as_str() {
            "has_owner" => facts.has_owner,
            "has_docs" => facts.has_docs,
            "has_endpoint" => facts.has_endpoint,
            "has_repo" => facts.has_repo,
            "tier1_slo" => facts.has_slo,
            "security_clean" => facts.open_critical_or_high_vulns == 0,
            _ => false,
        };
        let w = rule.weight.max(1);
        total += w;
        if passed {
            earned += w;
        } else if rule.required {
            standards_passed = false;
        }
        results.push(json!({
            "rule": rule.name,
            "category": rule.category,
            "checkKind": rule.check_kind,
            "required": rule.required,
            "weight": w,
            "passed": passed,
        }));
    }

    let score_pct = if total > 0 {
        ((earned as f64 / total as f64) * 10000.0).round() / 100.0
    } else {
        100.0
    };
    let level = if score_pct >= 90.0 && standards_passed {
        "gold"
    } else if score_pct >= 75.0 {
        "silver"
    } else if score_pct >= 50.0 {
        "bronze"
    } else {
        "needs_work"
    };

    ScorecardEvaluation {
        score_pct,
        level: level.into(),
        standards_passed,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_golden_path_and_evaluates_scorecards() {
        let rendered = render_golden_path(
            "rust-microservice",
            &json!({ "readmeTemplate": "# {{serviceName}}\nOwner: {{ownerTeam}}" }),
            &json!({ "serviceName": "billing-api", "ownerTeam": "core-pay" }),
        );
        assert_eq!(rendered["serviceName"], "billing-api");
        assert!(
            rendered["generatedFiles"]["README.md"]
                .as_str()
                .unwrap()
                .contains("Owner: core-pay")
        );

        let rules = vec![
            ScorecardRuleInput {
                name: "Owner assigned".into(),
                category: "governance".into(),
                check_kind: "has_owner".into(),
                weight: 40,
                required: true,
            },
            ScorecardRuleInput {
                name: "SLO defined".into(),
                category: "reliability".into(),
                check_kind: "tier1_slo".into(),
                weight: 60,
                required: true,
            },
        ];
        let gold = evaluate_scorecard(
            &EntityCheckFacts {
                has_owner: true,
                has_docs: true,
                has_endpoint: true,
                has_repo: true,
                has_slo: true,
                open_critical_or_high_vulns: 0,
            },
            &rules,
        );
        assert_eq!(gold.level, "gold");
        assert!(gold.standards_passed);

        let fail = evaluate_scorecard(
            &EntityCheckFacts {
                has_owner: true,
                has_docs: false,
                has_endpoint: false,
                has_repo: false,
                has_slo: false,
                open_critical_or_high_vulns: 0,
            },
            &rules,
        );
        assert!(!fail.standards_passed);
        assert_eq!(fail.score_pct, 40.0);
    }

    #[test]
    fn detects_dependency_cycles() {
        let g = analyze_dependency_graph(
            1,
            &[
                (1, 2, "depends_on".into()),
                (2, 3, "reads_db".into()),
                (3, 1, "depends_on".into()),
            ],
        );
        assert_eq!(g["hasCycle"], true);
        assert_eq!(g["downstreamIds"].as_array().unwrap().len(), 3);
    }
}
