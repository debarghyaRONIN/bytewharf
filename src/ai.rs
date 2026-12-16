//! AI & autonomous software delivery engine: cross-module SDLC synthesis, marketplace catalog,
//! execution policy & permission guardrails, and Model Context Protocol (MCP) JSON-RPC dispatch.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPolicyRules {
    pub allow_auto_deploy: bool,
    pub allow_auto_rollback: bool,
    pub allow_code_patches: bool,
    pub require_human_approval_for_prod: bool,
    pub max_actions_per_run: i64,
    pub allowed_scopes: Vec<String>,
}

impl Default for AgentPolicyRules {
    fn default() -> Self {
        Self {
            allow_auto_deploy: false,
            allow_auto_rollback: true,
            allow_code_patches: true,
            require_human_approval_for_prod: true,
            max_actions_per_run: 5,
            allowed_scopes: vec![
                "read".into(),
                "analyze".into(),
                "suggest".into(),
                "rollback".into(),
            ],
        }
    }
}

pub fn marketplace_catalog() -> Vec<Value> {
    vec![
        json!({ "slug": "pipeline-architect", "name": "Pipeline Architect", "roleKind": "pipeline_gen", "description": "Generates & optimizes YAML pipelines with caching and matrix stages.", "scopes": ["read", "analyze", "suggest"] }),
        json!({ "slug": "code-reviewer", "name": "Autonomous Code Reviewer", "roleKind": "code_review", "description": "Audits diffs for security flaws, performance bugs & missing tests.", "scopes": ["read", "analyze", "suggest"] }),
        json!({ "slug": "sre-investigator", "name": "Autonomous SRE Agent", "roleKind": "sre_agent", "description": "Investigates incidents across logs, traces & SLOs and triggers safe rollbacks.", "scopes": ["read", "analyze", "rollback"] }),
        json!({ "slug": "sec-remediator", "name": "Security & IaC Remediator", "roleKind": "security_remediation", "description": "Produces minimal patches for SAST/SCA/K8s/Terraform vulnerabilities.", "scopes": ["read", "analyze", "patch"] }),
        json!({ "slug": "qa-test-agent", "name": "AI Test & Coverage Agent", "roleKind": "test_gen", "description": "Generates regression tests and repairs flaky browser/API selectors.", "scopes": ["read", "analyze", "patch"] }),
        json!({ "slug": "finops-optimizer", "name": "AI Cost & Flag Cleanup Agent", "roleKind": "cost_opt", "description": "Identifies idle cloud spend and stale feature flags for removal.", "scopes": ["read", "analyze", "suggest"] }),
    ]
}

/// Evaluates whether an autonomous agent run satisfies permission boundaries or needs HIL approval.
pub fn evaluate_agent_guardrails(
    policy: &AgentPolicyRules,
    agent_scopes: &[String],
    requested_action: &str,
    target_env: &str,
    agent_requires_approval: bool,
) -> (bool, bool, String) {
    if !agent_scopes
        .iter()
        .any(|s| s == requested_action || s == "*")
        && requested_action != "analyze"
    {
        return (
            false,
            false,
            format!("agent lacks scope '{requested_action}'"),
        );
    }
    if requested_action == "deploy" && !policy.allow_auto_deploy {
        return (
            true,
            true,
            "execution policy requires human approval for auto-deploy".into(),
        );
    }
    if requested_action == "patch" && !policy.allow_code_patches {
        return (
            false,
            false,
            "execution policy disallows autonomous code patches".into(),
        );
    }
    let env_prod = matches!(
        target_env.to_ascii_lowercase().as_str(),
        "prod" | "production"
    );
    if env_prod && policy.require_human_approval_for_prod {
        return (
            true,
            true,
            "production target requires human-in-the-loop approval".into(),
        );
    }
    if agent_requires_approval && requested_action != "analyze" {
        return (
            true,
            true,
            "agent configuration requires human approval before execution".into(),
        );
    }
    (true, false, "permitted".into())
}

/// Generates grounded SDLC engineering recommendations, code/pipeline patches, and action plans
/// from cross-module project context (findings, incidents, costs, flags, graph).
pub fn synthesize_sdlc_agent(
    role_kind: &str,
    prompt: &str,
    context: &Value,
) -> (String, Vec<Value>) {
    let open_vulns = context["openCriticalHighVulns"].as_i64().unwrap_or(0);
    let open_incidents = context["openIncidents"].as_i64().unwrap_or(0);
    let stale_flags = context["staleFlags"].as_i64().unwrap_or(0);
    let potential_savings = context["potentialSavingsUsd"].as_f64().unwrap_or(0.0);

    match role_kind {
        "pipeline_gen" | "pipeline_opt" => (
            format!(
                "### Generated CI/CD Pipeline Plan\n\nPrompt: `{prompt}`\n\n```yaml\nversion: 1\njobs:\n  build:\n    cache: [target, node_modules]\n    steps:\n      - cargo test --locked\n      - cargo clippy -- -D warnings\n```\n"
            ),
            vec![json!({ "type": "create_pipeline_yaml", "scope": "suggest" })],
        ),
        "sre_agent" | "incident_investigator" | "auto_rollback" | "root_cause" => (
            format!(
                "### SRE Root Cause & Recovery Analysis\n\n- Open Incidents: **{open_incidents}**\n- Open Crit/High Vulns: **{open_vulns}**\n- Recommendation: Roll back latest unhealthy release if burn rate > 2.0x and correlate error spans.\n"
            ),
            vec![json!({ "type": "rollback_release", "scope": "rollback" })],
        ),
        "security_remediation" | "iac_remediation" | "k8s_remediation" | "code_review" => (
            format!(
                "### Security & Code Remediation Plan\n\n- Open Crit/High Vulnerabilities: **{open_vulns}**\n- Action: Upgrade vulnerable dependencies, enforce non-root container securityContext, and block hardcoded secrets.\n"
            ),
            vec![json!({ "type": "apply_security_patch", "scope": "patch" })],
        ),
        "flag_cleanup" | "cost_opt" => (
            format!(
                "### FinOps & Hygiene Recommendations\n\n- Stale Feature Flags: **{stale_flags}**\n- Estimated Monthly Savings: **${potential_savings:.2}**\n"
            ),
            vec![json!({ "type": "cleanup_flags_and_idle", "scope": "suggest" })],
        ),
        _ => (
            format!(
                "### Autonomous Delivery Assistant\n\nContext summary across SDLC graph: **{open_incidents}** open incidents, **{open_vulns}** open critical/high findings, **{stale_flags}** stale flags, **${potential_savings:.2}** optimization savings.\n\nQuery handled: _{prompt}_"
            ),
            vec![json!({ "type": "analyze_context", "scope": "analyze" })],
        ),
    }
}

pub fn mcp_tools_manifest() -> Vec<Value> {
    vec![
        json!({
            "name": "query_sdlc_graph",
            "description": "Retrieve connected services, pipelines, vulnerabilities, incidents and flags for a Bytewharf project.",
            "inputSchema": { "type": "object", "properties": { "projectSlug": { "type": "string" } }, "required": ["projectSlug"] }
        }),
        json!({
            "name": "run_autonomous_agent",
            "description": "Invoke a Bytewharf autonomous SDLC agent with policy and HITL guardrails.",
            "inputSchema": { "type": "object", "properties": { "projectSlug": { "type": "string" }, "agentSlug": { "type": "string" }, "prompt": { "type": "string" } }, "required": ["projectSlug", "agentSlug", "prompt"] }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_execution_policies_and_synthesizes_agents() {
        let policy = AgentPolicyRules::default();
        let scopes = vec![
            "read".into(),
            "analyze".into(),
            "deploy".into(),
            "patch".into(),
        ];

        // auto_deploy = false triggers HIL approval
        let (ok, hil, _) = evaluate_agent_guardrails(&policy, &scopes, "deploy", "staging", false);
        assert!(ok && hil);

        // read-only scope rejects patch action
        let (ok_deny, _, _) =
            evaluate_agent_guardrails(&policy, &["read".into()], "patch", "staging", false);
        assert!(!ok_deny);

        let (md, actions) = synthesize_sdlc_agent(
            "sre_agent",
            "Investigate checkout latency",
            &json!({ "openIncidents": 2, "openCriticalHighVulns": 1 }),
        );
        assert!(md.contains("Open Incidents: **2**"));
        assert_eq!(actions[0]["type"], "rollback_release");
    }
}
