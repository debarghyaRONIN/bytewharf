//! HashiCorp Vault KV (v1 and v2) connector with Token and AppRole authentication.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ConnectorError, check_http_scheme, pinned_client};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VaultConfig {
    pub address: String,
    pub namespace: String,
    pub mount: String,
    pub kv_version: u8,
    pub role_id: String,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            address: String::new(),
            namespace: String::new(),
            mount: "secret".into(),
            kv_version: 2,
            role_id: String::new(),
        }
    }
}

impl VaultConfig {
    pub fn validate(&self, auth_mode: &str, allow_private: bool) -> Result<(), String> {
        check_http_scheme(&self.address, allow_private)?;
        if !matches!(self.kv_version, 1 | 2) {
            return Err("Vault kvVersion must be 1 or 2".into());
        }
        if self.mount.trim().is_empty() {
            return Err("Vault mount cannot be empty".into());
        }
        match auth_mode {
            "token" => {}
            "approle" => {
                if self.role_id.trim().is_empty() {
                    return Err("AppRole auth requires roleId".into());
                }
            }
            _ => return Err("Vault authMode must be token or approle".into()),
        }
        Ok(())
    }

    fn base(&self) -> String {
        self.address.trim_end_matches('/').to_string()
    }
}

async fn login(
    client: &reqwest::Client,
    cfg: &VaultConfig,
    auth_mode: &str,
    secret: &str,
) -> Result<String, ConnectorError> {
    if auth_mode == "token" {
        if secret.is_empty() {
            return Err(ConnectorError("Vault token is missing".into()));
        }
        return Ok(secret.to_string());
    }
    let url = format!("{}/v1/auth/approle/login", cfg.base());
    let mut req = client.post(&url).json(&json!({
        "role_id": cfg.role_id,
        "secret_id": secret,
    }));
    if !cfg.namespace.is_empty() {
        req = req.header("X-Vault-Namespace", &cfg.namespace);
    }
    let res = req
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Vault login request failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Vault AppRole login failed with status {}",
            res.status()
        )));
    }
    let body: Value = res
        .json()
        .await
        .map_err(|e| ConnectorError(format!("Vault login response invalid: {e}")))?;
    body.get("auth")
        .and_then(|a| a.get("client_token"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| ConnectorError("Vault AppRole response missing client_token".into()))
}

pub async fn test(
    cfg: &VaultConfig,
    auth_mode: &str,
    secret: &str,
    allow_private: bool,
) -> Result<(), ConnectorError> {
    let url = format!("{}/v1/auth/token/lookup-self", cfg.base());
    let client = pinned_client(&url, allow_private).await?;
    let token = login(&client, cfg, auth_mode, secret).await?;
    let mut req = client.get(&url).header("X-Vault-Token", &token);
    if !cfg.namespace.is_empty() {
        req = req.header("X-Vault-Namespace", &cfg.namespace);
    }
    let res = req
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Vault lookup failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Vault token check failed with status {}",
            res.status()
        )));
    }
    Ok(())
}

pub async fn fetch(
    cfg: &VaultConfig,
    auth_mode: &str,
    secret: &str,
    path: &str,
    key: Option<&str>,
    allow_private: bool,
) -> Result<String, ConnectorError> {
    let mount = cfg.mount.trim_matches('/');
    let path = path.trim_start_matches('/');
    if path.contains(['\\', '%', '?', '#']) || path.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(ConnectorError(
            "the secret path may not contain '..', '%', '?', '#' or backslashes".into(),
        ));
    }
    let url = if cfg.kv_version == 2 {
        format!("{}/v1/{mount}/data/{path}", cfg.base())
    } else {
        format!("{}/v1/{mount}/{path}", cfg.base())
    };
    let client = pinned_client(&url, allow_private).await?;
    let token = login(&client, cfg, auth_mode, secret).await?;
    let mut req = client.get(&url).header("X-Vault-Token", &token);
    if !cfg.namespace.is_empty() {
        req = req.header("X-Vault-Namespace", &cfg.namespace);
    }
    let res = req
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Vault fetch failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Vault returned status {} for {path}",
            res.status()
        )));
    }
    let body: Value = res
        .json()
        .await
        .map_err(|e| ConnectorError(format!("Vault response invalid JSON: {e}")))?;
    let data = if cfg.kv_version == 2 {
        body.get("data").and_then(|d| d.get("data"))
    } else {
        body.get("data")
    }
    .and_then(|d| d.as_object())
    .ok_or_else(|| ConnectorError("Vault response missing secret data".into()))?;

    let val = match key {
        Some(k) => data
            .get(k)
            .ok_or_else(|| ConnectorError(format!("key {k:?} not found in Vault secret")))?,
        None => data
            .get("value")
            .or_else(|| (data.len() == 1).then(|| data.values().next()).flatten())
            .ok_or_else(|| {
                ConnectorError("specify #key on the Vault path or store a 'value' field".into())
            })?,
    };
    match val {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        other => Ok(other.to_string()),
    }
}
