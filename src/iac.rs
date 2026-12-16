//! Pure-Rust Phase 23 Infrastructure as Code engine:
//! - Multi-engine parser for Terraform, OpenTofu, Terragrunt, AWS CDK, and Ansible
//! - Dependency-ordered deterministic planner (create, update, destroy diffs)
//! - Multi-cloud cost estimation (AWS, GCP, Azure, Kubernetes)
//! - Policy-as-code gate evaluation (budget caps, encryption, public ingress, cloud allowlist)
//! - Drift detection & Terraform v4 JSON state synthesis

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DesiredResource {
    pub address: String,
    pub resource_type: String,
    pub name: String,
    pub provider_name: String,
    pub cloud_provider: String,
    pub region: String,
    pub attributes: BTreeMap<String, Value>,
    pub estimated_monthly_cost: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedChange {
    pub address: String,
    pub action: String, // "create" | "update" | "delete" | "no-op"
    pub resource_type: String,
    pub cloud_provider: String,
    pub region: String,
    pub cost_before: f64,
    pub cost_after: f64,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSummary {
    pub add_count: i64,
    pub change_count: i64,
    pub destroy_count: i64,
    pub monthly_cost_before: f64,
    pub monthly_cost_after: f64,
    pub monthly_cost_delta: f64,
    pub changes: Vec<PlannedChange>,
    pub log_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftItem {
    pub address: String,
    pub drift_kind: String, // "modified" | "deleted_out_of_band" | "unmanaged"
    pub details: String,
}

static RE_TF_RES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{"#).unwrap());
static RE_TF_MOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*module\s+"([^"]+)"\s*\{"#).unwrap());
static RE_KV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*([A-Za-z0-9_-]+)\s*=\s*(.+)$"#).unwrap());
static RE_CDK_NEW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"new\s+(?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)\s*\(\s*[^,]+,\s*['"]([^'"]+)['"]"#)
        .unwrap()
});

pub fn infer_cloud(resource_type: &str) -> (&'static str, &'static str) {
    if resource_type.starts_with("aws_") {
        ("aws", "aws")
    } else if resource_type.starts_with("google_") {
        ("gcp", "google")
    } else if resource_type.starts_with("azurerm_") {
        ("azure", "azurerm")
    } else if resource_type.starts_with("kubernetes_") || resource_type.starts_with("helm_") {
        ("kubernetes", "kubernetes")
    } else if resource_type.starts_with("ansible_") {
        ("custom", "ansible")
    } else {
        ("custom", "local")
    }
}

pub fn estimate_resource_monthly_cost(resource_type: &str, attrs: &BTreeMap<String, Value>) -> f64 {
    let count = attrs
        .get("count")
        .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|i| i as f64)))
        .unwrap_or(1.0)
        .max(1.0);

    let inst = attrs
        .get("instance_type")
        .or_else(|| attrs.get("machine_type"))
        .or_else(|| attrs.get("vm_size"))
        .or_else(|| attrs.get("instance_class"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let unit = match resource_type {
        "aws_instance" | "google_compute_instance" | "azurerm_linux_virtual_machine" => {
            match inst {
                "t3.nano" | "e2-micro" | "Standard_B1s" => 4.2,
                "t3.micro" | "t2.micro" => 7.6,
                "t3.small" => 15.2,
                "t3.medium" | "e2-medium" => 30.4,
                "t3.large" | "m5.large" | "Standard_D2s_v3" => 68.5,
                "m5.xlarge" | "Standard_D4s_v3" => 140.2,
                _ => 24.0,
            }
        }
        "aws_db_instance" | "google_sql_database_instance" | "azurerm_mssql_database" => {
            if inst.contains("xlarge") {
                245.0
            } else if inst.contains("large") {
                120.0
            } else {
                48.0
            }
        }
        "aws_eks_cluster" | "google_container_cluster" | "azurerm_kubernetes_cluster" => 73.0,
        "aws_nat_gateway" => 32.85,
        "aws_lb" | "aws_alb" => 18.0,
        "aws_s3_bucket" | "google_storage_bucket" | "azurerm_storage_account" => {
            let gb = attrs
                .get("storage_gb")
                .or_else(|| attrs.get("allocated_storage"))
                .and_then(|v| v.as_f64())
                .unwrap_or(50.0);
            (gb * 0.023).max(1.0)
        }
        "kubernetes_deployment" | "helm_release" => 12.0,
        "ansible_playbook" | "ansible_host" => 5.0,
        _ => 10.0,
    };
    ((unit * count) * 100.0).round() / 100.0
}

fn interpolate_vars(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    for (k, v) in vars {
        s = s.replace(&format!("${{var.{k}}}"), v);
        s = s.replace(&format!("var.{k}"), v);
    }
    s
}

fn parse_hcl_value(raw: &str, vars: &BTreeMap<String, String>) -> Value {
    let t = raw.trim().trim_end_matches(',');
    if t == "true" {
        return Value::Bool(true);
    }
    if t == "false" {
        return Value::Bool(false);
    }
    if let Ok(n) = t.parse::<i64>() {
        return Value::Number(n.into());
    }
    if let Ok(f) = t.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return Value::Number(num);
    }
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        let items: Vec<Value> = inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| parse_hcl_value(s, vars))
            .collect();
        return Value::Array(items);
    }
    Value::String(interpolate_vars(t, vars))
}

fn extract_block_attrs(
    src: &str,
    body_start: usize,
    vars: &BTreeMap<String, String>,
) -> BTreeMap<String, Value> {
    let mut attrs = BTreeMap::new();
    let mut depth = 1usize;
    let mut body_end = src.len();
    for (i, ch) in src[body_start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    body_end = body_start + i;
                    break;
                }
            }
            _ => {}
        }
    }
    for line in src[body_start..body_end].lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(c) = RE_KV.captures(trimmed) {
            let k = c[1].to_string();
            let v = parse_hcl_value(&c[2], vars);
            attrs.insert(k, v);
        }
    }
    attrs
}

/// Extracts declared infrastructure resources across Terraform, OpenTofu, Terragrunt, AWS CDK,
/// and Ansible sources.
pub fn parse_iac_source(
    engine: &str,
    files: &BTreeMap<String, String>,
    vars: &BTreeMap<String, String>,
) -> Vec<DesiredResource> {
    let mut resources = Vec::new();
    let default_region = vars
        .get("region")
        .or_else(|| vars.get("aws_region"))
        .cloned()
        .unwrap_or_else(|| "us-east-1".to_string());

    for (path, content) in files {
        let low = path.to_ascii_lowercase();
        let is_tf = low.ends_with(".tf")
            || low.ends_with(".tofu")
            || matches!(engine, "terraform" | "opentofu");
        let is_tg = low.ends_with("terragrunt.hcl") || engine == "terragrunt";
        let is_cdk = low.ends_with(".ts")
            || low.ends_with(".py")
            || low.ends_with("cdk.json")
            || engine == "cdk";
        let is_ansible = low.ends_with(".yml") || low.ends_with(".yaml") || engine == "ansible";

        if is_tf || is_tg {
            for cap in RE_TF_RES.captures_iter(content) {
                let full_match = cap.get(0).unwrap();
                let rtype = cap[1].to_string();
                let rname = cap[2].to_string();
                let attrs = extract_block_attrs(content, full_match.end(), vars);
                let (cloud, prov) = infer_cloud(&rtype);
                let region = attrs
                    .get("region")
                    .or_else(|| attrs.get("location"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&default_region)
                    .to_string();
                let cost = estimate_resource_monthly_cost(&rtype, &attrs);
                resources.push(DesiredResource {
                    address: format!("{rtype}.{rname}"),
                    resource_type: rtype,
                    name: rname,
                    provider_name: prov.into(),
                    cloud_provider: cloud.into(),
                    region,
                    attributes: attrs,
                    estimated_monthly_cost: cost,
                });
            }
            if is_tg && resources.is_empty() && content.contains("terraform") {
                let mut attrs = BTreeMap::new();
                for line in content.lines() {
                    if let Some(c) = RE_KV.captures(line.trim()) {
                        attrs.insert(c[1].to_string(), parse_hcl_value(&c[2], vars));
                    }
                }
                for cap in RE_TF_MOD.captures_iter(content) {
                    let mname = cap[1].to_string();
                    resources.push(DesiredResource {
                        address: format!("terragrunt_unit.{mname}"),
                        resource_type: "terragrunt_unit".into(),
                        name: mname,
                        provider_name: "terragrunt".into(),
                        cloud_provider: "aws".into(),
                        region: default_region.clone(),
                        attributes: attrs.clone(),
                        estimated_monthly_cost: 25.0,
                    });
                }
                if content.contains("source") && resources.is_empty() {
                    resources.push(DesiredResource {
                        address: format!("terragrunt_unit.{}", path.replace(['/', '.'], "_")),
                        resource_type: "terragrunt_unit".into(),
                        name: path.clone(),
                        provider_name: "terragrunt".into(),
                        cloud_provider: "aws".into(),
                        region: default_region.clone(),
                        attributes: attrs,
                        estimated_monthly_cost: 25.0,
                    });
                }
            }
        }

        if is_cdk {
            for cap in RE_CDK_NEW.captures_iter(content) {
                let construct = cap[1].to_string();
                let id = cap[2].to_string();
                let mapped_type = match construct.as_str() {
                    "Bucket" => "aws_s3_bucket",
                    "Instance" => "aws_instance",
                    "DatabaseInstance" => "aws_db_instance",
                    "Cluster" => "aws_eks_cluster",
                    "Vpc" => "aws_vpc",
                    _ => "aws_cdk_construct",
                };
                let attrs =
                    BTreeMap::from([("construct".to_string(), Value::String(construct.clone()))]);
                let cost = estimate_resource_monthly_cost(mapped_type, &attrs);
                resources.push(DesiredResource {
                    address: format!("cdk.{construct}.{id}"),
                    resource_type: mapped_type.into(),
                    name: id,
                    provider_name: "aws-cdk".into(),
                    cloud_provider: "aws".into(),
                    region: default_region.clone(),
                    attributes: attrs,
                    estimated_monthly_cost: cost,
                });
            }
        }

        if is_ansible
            && let Ok(doc) = serde_yaml_ng::from_str::<Value>(content)
            && let Some(plays) = doc.as_array()
        {
            for (pi, play) in plays.iter().enumerate() {
                let hosts = play
                    .get("hosts")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all")
                    .to_string();
                if let Some(tasks) = play.get("tasks").and_then(|v| v.as_array()) {
                    for (ti, t) in tasks.iter().enumerate() {
                        let tname = t
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("task_{pi}_{ti}"));
                        let mut attrs = BTreeMap::new();
                        attrs.insert("hosts".into(), Value::String(hosts.clone()));
                        if let Some(obj) = t.as_object() {
                            for (k, v) in obj {
                                attrs.insert(k.clone(), v.clone());
                            }
                        }
                        let slug = tname
                            .to_ascii_lowercase()
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                            .collect::<String>();
                        resources.push(DesiredResource {
                            address: format!("ansible_task.{slug}"),
                            resource_type: "ansible_playbook".into(),
                            name: tname,
                            provider_name: "ansible".into(),
                            cloud_provider: "custom".into(),
                            region: hosts.clone(),
                            attributes: attrs,
                            estimated_monthly_cost: 5.0,
                        });
                    }
                }
            }
        }
    }

    // Deduplicate by address, keeping last declared
    let mut by_addr = BTreeMap::new();
    for r in resources {
        by_addr.insert(r.address.clone(), r);
    }
    by_addr.into_values().collect()
}

/// Computes deterministic create/update/destroy plan against prior state resources.
pub fn plan_changes(
    desired: &[DesiredResource],
    current: &[DesiredResource],
    destroy: bool,
) -> PlanSummary {
    let target: Vec<DesiredResource> = if destroy {
        Vec::new()
    } else {
        desired.to_vec()
    };
    let cur_map: BTreeMap<&str, &DesiredResource> =
        current.iter().map(|r| (r.address.as_str(), r)).collect();
    let des_map: BTreeMap<&str, &DesiredResource> =
        target.iter().map(|r| (r.address.as_str(), r)).collect();

    let mut all_addrs = BTreeSet::new();
    for r in current {
        all_addrs.insert(r.address.clone());
    }
    for r in &target {
        all_addrs.insert(r.address.clone());
    }

    let mut add = 0i64;
    let mut change = 0i64;
    let mut del = 0i64;
    let mut cost_before = 0.0f64;
    let mut cost_after = 0.0f64;
    let mut changes = Vec::new();
    let mut lines = Vec::new();

    for addr in all_addrs {
        match (cur_map.get(addr.as_str()), des_map.get(addr.as_str())) {
            (None, Some(d)) => {
                add += 1;
                cost_after += d.estimated_monthly_cost;
                lines.push(format!(
                    "  + {} ({}, ${:.2}/mo)",
                    d.address, d.cloud_provider, d.estimated_monthly_cost
                ));
                changes.push(PlannedChange {
                    address: d.address.clone(),
                    action: "create".into(),
                    resource_type: d.resource_type.clone(),
                    cloud_provider: d.cloud_provider.clone(),
                    region: d.region.clone(),
                    cost_before: 0.0,
                    cost_after: d.estimated_monthly_cost,
                    before: Value::Null,
                    after: json!(d.attributes),
                });
            }
            (Some(c), Some(d)) => {
                cost_before += c.estimated_monthly_cost;
                cost_after += d.estimated_monthly_cost;
                if c.attributes != d.attributes || c.region != d.region {
                    change += 1;
                    lines.push(format!(
                        "  ~ {} ({} -> ${:.2}/mo)",
                        d.address, c.region, d.estimated_monthly_cost
                    ));
                    changes.push(PlannedChange {
                        address: d.address.clone(),
                        action: "update".into(),
                        resource_type: d.resource_type.clone(),
                        cloud_provider: d.cloud_provider.clone(),
                        region: d.region.clone(),
                        cost_before: c.estimated_monthly_cost,
                        cost_after: d.estimated_monthly_cost,
                        before: json!(c.attributes),
                        after: json!(d.attributes),
                    });
                }
            }
            (Some(c), None) => {
                del += 1;
                cost_before += c.estimated_monthly_cost;
                lines.push(format!(
                    "  - {} (destroy, saves ${:.2}/mo)",
                    c.address, c.estimated_monthly_cost
                ));
                changes.push(PlannedChange {
                    address: c.address.clone(),
                    action: "delete".into(),
                    resource_type: c.resource_type.clone(),
                    cloud_provider: c.cloud_provider.clone(),
                    region: c.region.clone(),
                    cost_before: c.estimated_monthly_cost,
                    cost_after: 0.0,
                    before: json!(c.attributes),
                    after: Value::Null,
                });
            }
            (None, None) => {}
        }
    }

    let delta = ((cost_after - cost_before) * 100.0).round() / 100.0;
    let log_text = if lines.is_empty() {
        "No changes. Infrastructure is up-to-date.".into()
    } else {
        format!(
            "Plan: {add} to add, {change} to change, {del} to destroy.\nMonthly cost: ${cost_before:.2} -> ${cost_after:.2} (delta {delta:+.2}/mo)\n{}",
            lines.join("\n")
        )
    };

    PlanSummary {
        add_count: add,
        change_count: change,
        destroy_count: del,
        monthly_cost_before: (cost_before * 100.0).round() / 100.0,
        monthly_cost_after: (cost_after * 100.0).round() / 100.0,
        monthly_cost_delta: delta,
        changes,
        log_text,
    }
}

pub fn detect_drift(desired: &[DesiredResource], live: &[DesiredResource]) -> Vec<DriftItem> {
    let des_map: BTreeMap<&str, &DesiredResource> =
        desired.iter().map(|r| (r.address.as_str(), r)).collect();
    let live_map: BTreeMap<&str, &DesiredResource> =
        live.iter().map(|r| (r.address.as_str(), r)).collect();

    let mut drift = Vec::new();
    for (addr, d) in &des_map {
        match live_map.get(addr) {
            None => drift.push(DriftItem {
                address: (*addr).to_string(),
                drift_kind: "deleted_out_of_band".into(),
                details: "Resource declared in desired state is missing in live infrastructure."
                    .into(),
            }),
            Some(l) if l.attributes != d.attributes => drift.push(DriftItem {
                address: (*addr).to_string(),
                drift_kind: "modified".into(),
                details: "Live resource attributes differ from managed state.".into(),
            }),
            _ => {}
        }
    }
    for addr in live_map.keys() {
        if !des_map.contains_key(addr) {
            drift.push(DriftItem {
                address: (*addr).to_string(),
                drift_kind: "unmanaged".into(),
                details: "Resource exists in environment outside managed IaC state.".into(),
            });
        }
    }
    drift
}

pub fn build_tf_state(
    serial: i64,
    lineage: &str,
    resources: &[DesiredResource],
    outputs: &Value,
) -> (Value, String) {
    let state = json!({
        "version": 4,
        "terraform_version": "1.9.0",
        "serial": serial,
        "lineage": lineage,
        "outputs": outputs,
        "resources": resources.iter().map(|r| json!({
            "mode": "managed",
            "type": r.resource_type,
            "name": r.name,
            "provider": format!("provider[\"registry.terraform.io/hashicorp/{}\"]", r.provider_name),
            "instances": [{
                "attributes": r.attributes,
            }]
        })).collect::<Vec<_>>()
    });
    let sha = hex::encode(Sha256::digest(state.to_string().as_bytes()));
    (state, sha)
}
