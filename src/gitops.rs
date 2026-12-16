//! Pure helpers for Phase 18 GitOps & CRDs: live cluster drift comparison (`json_drift`),
//! Kubernetes CustomResourceDefinition parsing & schema extraction, semver version comparison for
//! CRD dependencies, and recursive OpenAPI v3 Custom Resource validation.

use serde_json::Value;

use crate::store::DriftItem;

/// Compares a desired resource (from Git) against a live resource fetched from the Kubernetes API,
/// returning field paths where live state has drifted from Git.
pub fn diff_kubernetes_resource(desired: &Value, live: &Value) -> Vec<String> {
    let mut diffs = Vec::new();
    // Compare key top-level sections commonly reconciled by GitOps (`spec`, `data`, `metadata.labels`).
    if let Some(d_spec) = desired.get("spec") {
        let l_spec = live.get("spec").unwrap_or(&Value::Null);
        collect_subset_diffs("spec", d_spec, l_spec, &mut diffs);
    }
    if let Some(d_data) = desired.get("data") {
        let l_data = live.get("data").unwrap_or(&Value::Null);
        collect_subset_diffs("data", d_data, l_data, &mut diffs);
    }
    if let Some(d_lbls) = desired.get("metadata").and_then(|m| m.get("labels")) {
        let l_lbls = live
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .unwrap_or(&Value::Null);
        collect_subset_diffs("metadata.labels", d_lbls, l_lbls, &mut diffs);
    }
    diffs
}

fn collect_subset_diffs(prefix: &str, desired: &Value, live: &Value, out: &mut Vec<String>) {
    match (desired, live) {
        (Value::Object(dm), Value::Object(lm)) => {
            for (k, dv) in dm {
                let path = format!("{prefix}.{k}");
                match lm.get(k) {
                    Some(lv) => collect_subset_diffs(&path, dv, lv, out),
                    None => out.push(path),
                }
            }
        }
        (Value::Array(da), Value::Array(la)) => {
            if da.len() != la.len() {
                out.push(prefix.to_string());
            } else {
                for (i, (dv, lv)) in da.iter().zip(la.iter()).enumerate() {
                    collect_subset_diffs(&format!("{prefix}[{i}]"), dv, lv, out);
                }
            }
        }
        (d, l) if d != l => out.push(prefix.to_string()),
        _ => {}
    }
}

pub struct ParsedCrd {
    pub group: String,
    pub kind: String,
    pub plural: String,
    pub scope: String,
    pub open_api_schema: Value,
    pub errors: Vec<String>,
}

/// Validates a Kubernetes CustomResourceDefinition (`apiextensions.k8s.io/v1`) YAML document and
/// extracts metadata plus its served OpenAPI v3 schema.
pub fn parse_and_validate_crd(yaml: &str) -> ParsedCrd {
    let mut errors = Vec::new();
    let val: Value = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(yaml)
        .ok()
        .and_then(|v| serde_json::to_value(v).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            return ParsedCrd {
                group: String::new(),
                kind: String::new(),
                plural: String::new(),
                scope: "Namespaced".into(),
                open_api_schema: Value::Null,
                errors: vec!["CRD must be a valid YAML object".into()],
            };
        }
    };

    let kind_hdr = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind_hdr != "CustomResourceDefinition" {
        errors.push("resource kind must be CustomResourceDefinition".into());
    }
    let spec = val.get("spec").and_then(|s| s.as_object());
    let group = spec
        .and_then(|s| s.get("group"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if group.trim().is_empty() {
        errors.push("CRD spec.group is required".into());
    }
    let names = spec
        .and_then(|s| s.get("names"))
        .and_then(|n| n.as_object());
    let kind = names
        .and_then(|n| n.get("kind"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let plural = names
        .and_then(|n| n.get("plural"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if kind.is_empty() || plural.is_empty() {
        errors.push("CRD spec.names.kind and spec.names.plural are required".into());
    }
    let scope = spec
        .and_then(|s| s.get("scope"))
        .and_then(|v| v.as_str())
        .unwrap_or("Namespaced")
        .to_string();
    if !matches!(scope.as_str(), "Namespaced" | "Cluster") {
        errors.push("CRD spec.scope must be Namespaced or Cluster".into());
    }

    let mut schema = Value::Null;
    match spec
        .and_then(|s| s.get("versions"))
        .and_then(|v| v.as_array())
    {
        Some(versions) if !versions.is_empty() => {
            let chosen = versions
                .iter()
                .find(|v| v.get("served").and_then(|b| b.as_bool()) == Some(true))
                .unwrap_or(&versions[0]);
            if let Some(s) = chosen.get("schema").and_then(|s| s.get("openAPIV3Schema")) {
                schema = s.clone();
            } else {
                errors.push("CRD version missing schema.openAPIV3Schema".into());
            }
        }
        _ => errors.push("CRD spec.versions must contain at least one version".into()),
    }

    ParsedCrd {
        group,
        kind,
        plural,
        scope,
        open_api_schema: schema,
        errors,
    }
}

/// Validates a Custom Resource YAML document against a CRD's metadata and OpenAPI v3 schema.
pub fn validate_custom_resource(
    cr_yaml: &str,
    expected_group: &str,
    expected_kind: &str,
    schema: &Value,
) -> (bool, Vec<String>, Option<Value>) {
    let mut errors = Vec::new();
    let val: Value = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(cr_yaml)
        .ok()
        .and_then(|v| serde_json::to_value(v).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            return (
                false,
                vec!["Custom Resource must be valid YAML mapping".into()],
                None,
            );
        }
    };

    let api_ver = val.get("apiVersion").and_then(|v| v.as_str()).unwrap_or("");
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if !api_ver.starts_with(&format!("{expected_group}/")) {
        errors.push(format!(
            "apiVersion {api_ver:?} must belong to CRD group {expected_group:?}"
        ));
    }
    if kind != expected_kind {
        errors.push(format!(
            "kind {kind:?} does not match CRD kind {expected_kind:?}"
        ));
    }
    if val
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|n| n.as_str())
        .is_none_or(|s| s.trim().is_empty())
    {
        errors.push("metadata.name is required".into());
    }

    if !schema.is_null() {
        validate_against_schema("", &val, schema, &mut errors);
    }

    let ok = errors.is_empty();
    (ok, errors, Some(val))
}

fn validate_against_schema(path: &str, val: &Value, schema: &Value, errors: &mut Vec<String>) {
    let label = if path.is_empty() { "root" } else { path };
    if let Some(expected_type) = schema.get("type").and_then(|t| t.as_str()) {
        let type_ok = match expected_type {
            "object" => val.is_object(),
            "array" => val.is_array(),
            "string" => val.is_string(),
            "integer" => val.as_i64().is_some() || val.as_u64().is_some(),
            "number" => val.is_number(),
            "boolean" => val.is_boolean(),
            _ => true,
        };
        if !type_ok {
            errors.push(format!("{label}: expected type {expected_type}"));
            return;
        }
    }
    if let Some(obj) = val.as_object() {
        if let Some(reqs) = schema.get("required").and_then(|r| r.as_array()) {
            for r in reqs {
                if let Some(key) = r.as_str()
                    && !obj.contains_key(key)
                {
                    let p = if path.is_empty() {
                        key.to_string()
                    } else {
                        format!("{path}.{key}")
                    };
                    errors.push(format!("{p}: missing required field"));
                }
            }
        }
        if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
            for (k, sub_schema) in props {
                if let Some(sub_val) = obj.get(k) {
                    let sub_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    validate_against_schema(&sub_path, sub_val, sub_schema, errors);
                }
            }
        }
    }
    if let Some(arr) = val.as_array()
        && let Some(item_schema) = schema.get("items")
    {
        for (i, item) in arr.iter().enumerate() {
            validate_against_schema(&format!("{label}[{i}]"), item, item_schema, errors);
        }
    }
}

/// Compares `v` >= `min` across numeric dotted version segments (strips leading `v`).
pub fn version_satisfies(v: &str, min: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split(['.', '-', '+'])
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let a = parse(v);
    let b = parse(min);
    for i in 0..a.len().max(b.len()) {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    true
}

pub fn drift_item(doc: &Value, default_ns: &str, reason: &str, fields: Vec<String>) -> DriftItem {
    let kind = doc
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("Resource")
        .to_string();
    let name = doc
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("unknown")
        .to_string();
    let ns = doc
        .get("metadata")
        .and_then(|m| m.get("namespace"))
        .and_then(|n| n.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_ns)
        .to_string();
    DriftItem {
        resource: format!("{kind}/{name}"),
        kind,
        namespace: ns,
        reason: reason.into(),
        fields,
    }
}
