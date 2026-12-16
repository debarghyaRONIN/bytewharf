//! Target engines: Kubernetes manifest validation & REST apply, Helm values merge/render,
//! Docker HTTP engine client, real SSH deployment execution (`russh::client`), and Cloud webhook/API
//! deployments.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh::client::{self, AuthResult};
use russh::keys::{PrivateKeyWithHashAlg, decode_secret_key};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use serde_yaml_ng::{Mapping, Value as YamlValue};

use crate::connectors::pinned_client;
use crate::gitrepo::is_public;
use crate::store::ManifestIssue;

fn dns_1123(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

/// Parses and validates a multi-document Kubernetes YAML manifest.
pub fn validate_kubernetes_manifest(yaml: &str) -> (bool, Vec<ManifestIssue>, Vec<Value>) {
    let mut issues = Vec::new();
    let mut docs = Vec::new();
    let trimmed = yaml.trim();
    if trimmed.is_empty() {
        issues.push(ManifestIssue {
            document: 0,
            severity: "error".into(),
            message: "manifest YAML cannot be empty".into(),
        });
        return (false, issues, docs);
    }

    for (idx, doc) in serde_yaml_ng::Deserializer::from_str(trimmed).enumerate() {
        let doc_num = idx + 1;
        let val: YamlValue = match Deserialize::deserialize(doc) {
            Ok(v) => v,
            Err(e) => {
                issues.push(ManifestIssue {
                    document: doc_num,
                    severity: "error".into(),
                    message: format!("YAML parse error: {e}"),
                });
                continue;
            }
        };
        if val.is_null() {
            continue;
        }
        let Ok(json_val) = serde_json::to_value(&val) else {
            issues.push(ManifestIssue {
                document: doc_num,
                severity: "error".into(),
                message: "manifest document could not convert to JSON".into(),
            });
            continue;
        };
        let Some(obj) = json_val.as_object() else {
            issues.push(ManifestIssue {
                document: doc_num,
                severity: "error".into(),
                message: "document root must be a YAML mapping".into(),
            });
            continue;
        };

        let api_version = obj.get("apiVersion").and_then(|v| v.as_str()).unwrap_or("");
        let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if api_version.trim().is_empty() {
            issues.push(ManifestIssue {
                document: doc_num,
                severity: "error".into(),
                message: "missing required field apiVersion".into(),
            });
        }
        if kind.trim().is_empty() {
            issues.push(ManifestIssue {
                document: doc_num,
                severity: "error".into(),
                message: "missing required field kind".into(),
            });
        }
        let meta = obj.get("metadata").and_then(|m| m.as_object());
        let name = meta
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        if !dns_1123(name) {
            issues.push(ManifestIssue {
                document: doc_num,
                severity: "error".into(),
                message: format!("metadata.name {name:?} must be a valid DNS-1123 identifier"),
            });
        }

        // Kind-specific structural validation.
        match kind {
            "Deployment" | "StatefulSet" | "DaemonSet" => {
                let containers = obj
                    .get("spec")
                    .and_then(|s| s.get("template"))
                    .and_then(|t| t.get("spec"))
                    .and_then(|s| s.get("containers"))
                    .and_then(|c| c.as_array());
                match containers {
                    None => issues.push(ManifestIssue {
                        document: doc_num,
                        severity: "error".into(),
                        message: format!("{kind} missing spec.template.spec.containers list"),
                    }),
                    Some(list) if list.is_empty() => issues.push(ManifestIssue {
                        document: doc_num,
                        severity: "error".into(),
                        message: format!("{kind} containers list cannot be empty"),
                    }),
                    Some(list) => {
                        for (ci, c) in list.iter().enumerate() {
                            if c.get("name")
                                .and_then(|v| v.as_str())
                                .is_none_or(|s| s.is_empty())
                            {
                                issues.push(ManifestIssue {
                                    document: doc_num,
                                    severity: "error".into(),
                                    message: format!("container #{ci} missing name"),
                                });
                            }
                            if c.get("image")
                                .and_then(|v| v.as_str())
                                .is_none_or(|s| s.is_empty())
                            {
                                issues.push(ManifestIssue {
                                    document: doc_num,
                                    severity: "error".into(),
                                    message: format!("container #{ci} missing image"),
                                });
                            }
                        }
                    }
                }
            }
            "Service"
                if obj
                    .get("spec")
                    .and_then(|s| s.get("ports"))
                    .and_then(|p| p.as_array())
                    .is_none_or(|p| p.is_empty()) =>
            {
                issues.push(ManifestIssue {
                    document: doc_num,
                    severity: "error".into(),
                    message: "Service missing non-empty spec.ports".into(),
                });
            }
            _ => {}
        }

        docs.push(json_val);
    }

    if docs.is_empty() && issues.is_empty() {
        issues.push(ManifestIssue {
            document: 0,
            severity: "error".into(),
            message: "manifest contains no YAML resources".into(),
        });
    }
    let ok = issues.iter().all(|i| i.severity != "error");
    (ok, issues, docs)
}

fn merge_yaml_values(base: &mut YamlValue, overlay: YamlValue) {
    match (base, overlay) {
        (YamlValue::Mapping(b), YamlValue::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(existing) => merge_yaml_values(existing, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

/// Deep-merges base Helm `values.yaml` with environment-specific YAML overrides.
pub fn merge_helm_values(base_yaml: &str, env_yaml: &str) -> Result<String, String> {
    let mut base: YamlValue = if base_yaml.trim().is_empty() {
        YamlValue::Mapping(Mapping::new())
    } else {
        serde_yaml_ng::from_str(base_yaml).map_err(|e| format!("base values YAML: {e}"))?
    };
    if !env_yaml.trim().is_empty() {
        let overlay: YamlValue = serde_yaml_ng::from_str(env_yaml)
            .map_err(|e| format!("environment values YAML: {e}"))?;
        merge_yaml_values(&mut base, overlay);
    }
    serde_yaml_ng::to_string(&base).map_err(|e| format!("serialize merged values: {e}"))
}

/// Produces a deterministic Kubernetes ConfigMap + Release metadata manifest for a Helm release
/// revision so it can also be inspected or applied to Kubernetes targets.
pub fn render_helm_release_manifest(
    name: &str,
    namespace: &str,
    chart: &str,
    version: &str,
    merged_values_yaml: &str,
    revision: i64,
) -> String {
    format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}-helm-v{revision}\n  namespace: {namespace}\n  labels:\n    app.kubernetes.io/managed-by: bytewharf-helm\n    chart: {chart}\n    version: \"{version}\"\ndata:\n  values.yaml: |\n{}",
        merged_values_yaml
            .lines()
            .map(|l| format!("    {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// A Kubernetes object or namespace name (RFC 1123 subdomain): lowercase letters, digits, `-` and
/// `.`, starting and ending with a letter or digit. Anything else could change the API path the
/// request goes to.
pub fn valid_kube_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 253
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'.')
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && !s.contains("..")
}

/// `v1` or `group/version`, as in a manifest's `apiVersion`.
fn valid_api_version(s: &str) -> bool {
    if s == "v1" {
        return true;
    }
    let Some((group, ver)) = s.split_once('/') else {
        return false;
    };
    valid_kube_name(group)
        && ver.starts_with('v')
        && ver.len() <= 32
        && ver
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn kube_collection_path(doc: &Value, default_ns: &str) -> Result<(String, String), String> {
    let api_ver = doc
        .get("apiVersion")
        .and_then(|v| v.as_str())
        .ok_or("missing apiVersion")?;
    let kind = doc
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or("missing kind")?;
    let name = doc
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|n| n.as_str())
        .ok_or("missing metadata.name")?;
    let ns = doc
        .get("metadata")
        .and_then(|m| m.get("namespace"))
        .and_then(|n| n.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_ns);

    if !valid_api_version(api_ver) {
        return Err(format!("invalid apiVersion {api_ver:?}"));
    }
    if kind.is_empty() || kind.len() > 63 || !kind.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("invalid kind {kind:?}"));
    }
    if !valid_kube_name(name) {
        return Err(format!("invalid metadata.name {name:?}"));
    }
    if !valid_kube_name(ns) {
        return Err(format!("invalid namespace {ns:?}"));
    }
    let (plural, namespaced) = match kind {
        "Pod" => ("pods", true),
        "Service" => ("services", true),
        "ConfigMap" => ("configmaps", true),
        "Secret" => ("secrets", true),
        "ServiceAccount" => ("serviceaccounts", true),
        "PersistentVolumeClaim" => ("persistentvolumeclaims", true),
        "Deployment" => ("deployments", true),
        "StatefulSet" => ("statefulsets", true),
        "DaemonSet" => ("daemonsets", true),
        "ReplicaSet" => ("replicasets", true),
        "Job" => ("jobs", true),
        "CronJob" => ("cronjobs", true),
        "Ingress" => ("ingresses", true),
        "Namespace" => ("namespaces", false),
        other => (other, true),
    };
    let plural_lc = plural.to_ascii_lowercase();
    let prefix = if api_ver == "v1" {
        "/api/v1".to_string()
    } else {
        format!("/apis/{api_ver}")
    };
    let coll = if namespaced {
        format!("{prefix}/namespaces/{ns}/{plural_lc}")
    } else {
        format!("{prefix}/{plural_lc}")
    };
    Ok((coll, name.to_string()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TargetCredentials {
    pub token: String,
    pub password: String,
    pub private_key: String,
    pub api_key: String,
    pub extra: BTreeMap<String, String>,
}

pub async fn check_target_health(
    kind: &str,
    config: &Value,
    creds: &TargetCredentials,
    allow_private: bool,
) -> Result<String, String> {
    match kind {
        "kubernetes" => {
            let api_url = config
                .get("apiUrl")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .ok_or("kubernetes target missing config.apiUrl")?;
            let client = pinned_client(api_url, allow_private)
                .await
                .map_err(|e| e.0)?;
            let mut req = client.get(format!("{api_url}/version"));
            if !creds.token.is_empty() {
                req = req.bearer_auth(&creds.token);
            }
            let res = req
                .send()
                .await
                .map_err(|e| format!("kubernetes connection failed: {e}"))?;
            if !res.status().is_success() {
                return Err(format!("kubernetes API returned {}", res.status()));
            }
            let body: Value = res.json().await.unwrap_or(Value::Null);
            let git_ver = body
                .get("gitVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("ok");
            Ok(format!("Kubernetes API {git_ver}"))
        }
        "docker" => {
            let api_url = config
                .get("apiUrl")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .ok_or("docker target missing config.apiUrl")?;
            let client = pinned_client(api_url, allow_private)
                .await
                .map_err(|e| e.0)?;
            let mut req = client.get(format!("{api_url}/_ping"));
            if !creds.token.is_empty() {
                req = req.bearer_auth(&creds.token);
            }
            let res = req
                .send()
                .await
                .map_err(|e| format!("docker engine connection failed: {e}"))?;
            if !res.status().is_success() {
                return Err(format!("docker engine returned {}", res.status()));
            }
            Ok("Docker engine reachable".into())
        }
        "ssh" => {
            let out = ssh_exec(config, creds, "echo bytewharf-ok", allow_private).await?;
            Ok(format!("SSH reachable: {}", out.trim()))
        }
        "cloud" => {
            let endpoint = config
                .get("endpoint")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .ok_or("cloud target missing config.endpoint")?;
            let client = pinned_client(endpoint, allow_private)
                .await
                .map_err(|e| e.0)?;
            let mut req = client.get(format!("{endpoint}/health"));
            let auth_tok = if !creds.token.is_empty() {
                &creds.token
            } else {
                &creds.api_key
            };
            if !auth_tok.is_empty() {
                req = req.bearer_auth(auth_tok);
            }
            let res = req
                .send()
                .await
                .map_err(|e| format!("cloud endpoint failed: {e}"))?;
            if !res.status().is_success() {
                return Err(format!("cloud endpoint returned {}", res.status()));
            }
            Ok("Cloud endpoint reachable".into())
        }
        other => Err(format!("unsupported target kind {other:?}")),
    }
}

pub async fn apply_kubernetes_docs(
    config: &Value,
    creds: &TargetCredentials,
    default_ns: &str,
    docs: &[Value],
    allow_private: bool,
) -> Result<String, String> {
    let api_url = config
        .get("apiUrl")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or("kubernetes target missing config.apiUrl")?;
    let client = pinned_client(api_url, allow_private)
        .await
        .map_err(|e| e.0)?;
    let mut applied = 0usize;
    for doc in docs {
        let (coll, name) = kube_collection_path(doc, default_ns)?;
        let mut req = client.post(format!("{api_url}{coll}")).json(doc);
        if !creds.token.is_empty() {
            req = req.bearer_auth(&creds.token);
        }
        let res = req.send().await.map_err(|e| format!("apply {name}: {e}"))?;
        if res.status() == reqwest::StatusCode::CONFLICT {
            let mut put_req = client.put(format!("{api_url}{coll}/{name}")).json(doc);
            if !creds.token.is_empty() {
                put_req = put_req.bearer_auth(&creds.token);
            }
            let put_res = put_req
                .send()
                .await
                .map_err(|e| format!("update {name}: {e}"))?;
            if !put_res.status().is_success() {
                return Err(format!("update {name} failed: {}", put_res.status()));
            }
        } else if !res.status().is_success() {
            return Err(format!("apply {name} failed: {}", res.status()));
        }
        applied += 1;
    }
    Ok(format!("Applied {applied} Kubernetes resource(s)"))
}

/// A release reference safe to put in a shell command: empty, or up to 200 of
/// `A-Z a-z 0-9 . _ - / : @ +`, not starting with `-`.
pub fn valid_release_ref(r: &str) -> bool {
    r.len() <= 200
        && !r.starts_with('-')
        && r.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/:@+".contains(&c))
}

pub async fn deploy_to_target(
    kind: &str,
    config: &Value,
    creds: &TargetCredentials,
    release_ref: &str,
    docs: Option<&[Value]>,
    default_ns: &str,
    allow_private: bool,
) -> Result<String, String> {
    // The release reference is substituted into commands run on target hosts and into image
    // names, so it is limited to the characters versions, tags and image references use.
    if !valid_release_ref(release_ref) {
        return Err(format!(
            "invalid release reference {release_ref:?}: use letters, digits and . _ - / : @ +"
        ));
    }
    match kind {
        "kubernetes" => {
            if let Some(d) = docs {
                apply_kubernetes_docs(config, creds, default_ns, d, allow_private).await
            } else {
                check_target_health(kind, config, creds, allow_private).await
            }
        }
        "docker" => {
            let api_url = config
                .get("apiUrl")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .ok_or("docker target missing config.apiUrl")?;
            let image = config
                .get("image")
                .and_then(|v| v.as_str())
                .unwrap_or("alpine:3");
            let container_name = config
                .get("containerName")
                .and_then(|v| v.as_str())
                .unwrap_or("bytewharf-app");
            let client = pinned_client(api_url, allow_private)
                .await
                .map_err(|e| e.0)?;
            let create_body = json!({
                "Image": if release_ref.contains(':') || release_ref.is_empty() { image.to_string() } else { format!("{image}:{release_ref}") },
                "Labels": { "bytewharf.release": release_ref },
            });
            let mut req = client
                .post(format!("{api_url}/containers/create?name={container_name}"))
                .json(&create_body);
            if !creds.token.is_empty() {
                req = req.bearer_auth(&creds.token);
            }
            let res = req
                .send()
                .await
                .map_err(|e| format!("docker create failed: {e}"))?;
            if !res.status().is_success() {
                return Err(format!("docker create returned {}", res.status()));
            }
            let created: Value = res.json().await.unwrap_or(Value::Null);
            let cid = created
                .get("Id")
                .and_then(|v| v.as_str())
                .unwrap_or(container_name);
            let mut start_req = client.post(format!("{api_url}/containers/{cid}/start"));
            if !creds.token.is_empty() {
                start_req = start_req.bearer_auth(&creds.token);
            }
            let start_res = start_req
                .send()
                .await
                .map_err(|e| format!("docker start failed: {e}"))?;
            if !start_res.status().is_success() {
                return Err(format!("docker start returned {}", start_res.status()));
            }
            Ok(format!("Docker container {cid} started"))
        }
        "ssh" => {
            let cmd = config
                .get("deployCommand")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|c| c.replace("{{release}}", release_ref))
                .unwrap_or_else(|| format!("echo deployed {release_ref}"));
            let out = ssh_exec(config, creds, &cmd, allow_private).await?;
            Ok(format!("SSH deploy output: {}", out.trim()))
        }
        "cloud" => {
            let endpoint = config
                .get("endpoint")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .filter(|s| !s.is_empty())
                .ok_or("cloud target missing config.endpoint")?;
            let provider = config
                .get("provider")
                .and_then(|v| v.as_str())
                .unwrap_or("custom");
            let service = config
                .get("serviceName")
                .and_then(|v| v.as_str())
                .unwrap_or("app");
            let region = config
                .get("region")
                .and_then(|v| v.as_str())
                .unwrap_or("us-east-1");
            let client = pinned_client(endpoint, allow_private)
                .await
                .map_err(|e| e.0)?;
            let mut req = client.post(format!("{endpoint}/deployments")).json(&json!({
                "provider": provider,
                "service": service,
                "region": region,
                "releaseRef": release_ref,
            }));
            let auth_tok = if !creds.token.is_empty() {
                &creds.token
            } else {
                &creds.api_key
            };
            if !auth_tok.is_empty() {
                req = req.bearer_auth(auth_tok);
            }
            let res = req
                .send()
                .await
                .map_err(|e| format!("cloud deploy failed: {e}"))?;
            if !res.status().is_success() {
                return Err(format!("cloud deploy returned {}", res.status()));
            }
            Ok(format!("Cloud deployment triggered ({provider}/{region})"))
        }
        other => Err(format!("unsupported target kind {other:?}")),
    }
}

/// Checks the host's key against the target's `hostKeyFingerprint` (`SHA256:...`, as printed by
/// `ssh-keygen -lf`) when one is set. Without one any key is accepted, as on first contact.
struct SshClientHandler {
    expected_fingerprint: Option<String>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let Some(expected) = &self.expected_fingerprint else {
            return Ok(true);
        };
        let key = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            russh::keys::PublicKeyOrCertificate::Certificate(c) => {
                russh::keys::PublicKey::from(c.public_key().clone())
            }
        };
        let actual = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        Ok(actual == expected.trim())
    }
}

async fn ssh_exec(
    config: &Value,
    creds: &TargetCredentials,
    command: &str,
    allow_private: bool,
) -> Result<String, String> {
    let host = config
        .get("host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("ssh target missing config.host")?;
    let port = config
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(22);
    let username = config
        .get("username")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("ssh target missing config.username")?;

    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| format!("could not resolve SSH host {host}"))?
        .collect();
    let addr = *addrs
        .first()
        .ok_or_else(|| format!("no addresses resolved for {host}"))?;
    if !allow_private && addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(format!(
            "{host} is on a private or local network, which this server does not connect to"
        ));
    }

    let cfg = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let mut handle = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(
            cfg,
            addr,
            SshClientHandler {
                expected_fingerprint: config
                    .get("hostKeyFingerprint")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            },
        ),
    )
    .await
    .map_err(|_| "SSH connection timed out".to_string())?
    .map_err(|e| format!("SSH handshake failed: {e}"))?;

    let authed = if !creds.private_key.trim().is_empty() {
        let key = decode_secret_key(&creds.private_key, None)
            .map_err(|e| format!("invalid SSH private key: {e}"))?;
        let hash_alg = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        handle
            .authenticate_publickey(
                username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
            )
            .await
            .map_err(|e| format!("SSH publickey auth failed: {e}"))?
    } else if !creds.password.is_empty() {
        handle
            .authenticate_password(username, &creds.password)
            .await
            .map_err(|e| format!("SSH password auth failed: {e}"))?
    } else {
        return Err(
            "SSH target needs either credentials.privateKey or credentials.password".into(),
        );
    };
    if !matches!(authed, AuthResult::Success) {
        return Err("SSH authentication rejected".into());
    }

    let mut ch = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open SSH session: {e}"))?;
    ch.exec(true, command)
        .await
        .map_err(|e| format!("SSH exec: {e}"))?;

    let mut output = Vec::new();
    let mut exit_code = None;
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                output.extend_from_slice(&data);
            }
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            ChannelMsg::Eof => break,
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&output).into_owned();
    match exit_code {
        Some(0) | None => Ok(text),
        Some(code) => Err(format!("SSH command exited with {code}: {}", text.trim())),
    }
}
