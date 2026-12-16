//! Integrations engine: provider payload builders (GitHub, GitLab, Bitbucket, Jenkins, Jira,
//! Slack, Teams, Cloud, Custom), GraphQL query execution, OpenAPI & Terraform provider metadata.

use serde_json::{Value, json};

pub fn valid_provider(p: &str) -> bool {
    matches!(
        p,
        "github"
            | "gitlab"
            | "bitbucket"
            | "jenkins"
            | "jira"
            | "slack"
            | "teams"
            | "aws"
            | "azure"
            | "gcp"
            | "custom"
    )
}

pub fn format_provider_payload(provider: &str, action_kind: &str, params: &Value) -> Value {
    let title = params
        .get("title")
        .or_else(|| params.get("summary"))
        .and_then(|v| v.as_str())
        .unwrap_or("Bytewharf Event");
    let message = params
        .get("message")
        .or_else(|| params.get("description"))
        .and_then(|v| v.as_str())
        .unwrap_or(title);

    match provider {
        "slack" => json!({
            "text": title,
            "blocks": [{ "type": "section", "text": { "type": "mrkdwn", "text": format!("*{title}*\n{message}") } }],
        }),
        "teams" => json!({
            "@type": "MessageCard",
            "title": title,
            "text": message,
        }),
        "jira" => json!({
            "fields": {
                "project": { "key": params.get("projectKey").and_then(|v| v.as_str()).unwrap_or("ENG") },
                "summary": title,
                "description": message,
                "issuetype": { "name": params.get("issueType").and_then(|v| v.as_str()).unwrap_or("Task") },
            }
        }),
        "github" => json!({
            "event_type": action_kind,
            "client_payload": params,
        }),
        "jenkins" | "gitlab" | "bitbucket" => json!({
            "trigger": "bytewharf",
            "action": action_kind,
            "parameters": params,
        }),
        _ => json!({
            "provider": provider,
            "action": action_kind,
            "payload": params,
        }),
    }
}

/// Evaluates lightweight GraphQL queries over Bytewharf resources (`projects`, `releases`, `catalog`).
pub fn execute_graphql_query(
    query: &str,
    projects: &[Value],
    releases: &[Value],
    catalog: &[Value],
) -> Value {
    let q = query.trim();
    let mut data = serde_json::Map::new();
    if q.contains("__schema") {
        data.insert(
            "__schema".into(),
            json!({
                "queryType": { "name": "Query" },
                "types": ["Project", "Release", "CatalogEntity", "Integration"]
            }),
        );
    }
    if q.contains("projects") {
        data.insert("projects".into(), Value::Array(projects.to_vec()));
    }
    if q.contains("releases") {
        data.insert("releases".into(), Value::Array(releases.to_vec()));
    }
    if q.contains("catalog") {
        data.insert("catalog".into(), Value::Array(catalog.to_vec()));
    }
    json!({ "data": Value::Object(data) })
}

pub fn openapi_descriptor() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": { "title": "Bytewharf Platform API", "version": "1.0.0" },
        "paths": {
            "/api/v1/projects": { "get": { "summary": "List projects" }, "post": { "summary": "Create project" } },
            "/api/v1/projects/{project}/releases": { "get": { "summary": "List releases" }, "post": { "summary": "Create release" } },
            "/api/v1/projects/{project}/integrations": { "get": { "summary": "List integrations" }, "post": { "summary": "Create integration" } },
            "/api/v1/graphql": { "post": { "summary": "Execute GraphQL query" } }
        }
    })
}

pub fn terraform_provider_descriptor() -> Value {
    json!({
        "provider": "registry.bytewharf.local/bytewharf/bytewharf",
        "version": "1.0.0",
        "protocols": ["5.0", "6.0"],
        "resources": [
            "bytewharf_project",
            "bytewharf_environment",
            "bytewharf_feature_flag",
            "bytewharf_integration"
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_provider_payloads_and_graphql() {
        let slack = format_provider_payload(
            "slack",
            "notify_chat",
            &json!({ "title": "v1.0 Released", "message": "Production healthy" }),
        );
        assert_eq!(slack["text"], "v1.0 Released");
        let jira = format_provider_payload(
            "jira",
            "create_issue",
            &json!({ "projectKey": "OPS", "summary": "Rollback check" }),
        );
        assert_eq!(jira["fields"]["project"]["key"], "OPS");

        let gql = execute_graphql_query(
            "query { projects { slug } releases { version } }",
            &[json!({ "slug": "demo" })],
            &[json!({ "version": "v1.0.0" })],
            &[],
        );
        assert_eq!(gql["data"]["projects"][0]["slug"], "demo");
        assert_eq!(gql["data"]["releases"][0]["version"], "v1.0.0");
    }
}
