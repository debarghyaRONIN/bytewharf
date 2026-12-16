//! Azure Key Vault secrets connector with OAuth 2.0 client credentials or bearer token auth.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ConnectorError, check_http_scheme, extract_json_key, pinned_client};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AzureConfig {
    pub vault_url: String,
    pub tenant_id: String,
    pub client_id: String,
    /// Optional OAuth token endpoint override (for local stand-ins or sovereign clouds).
    pub token_endpoint: String,
    pub api_version: String,
}

impl Default for AzureConfig {
    fn default() -> Self {
        Self {
            vault_url: String::new(),
            tenant_id: String::new(),
            client_id: String::new(),
            token_endpoint: String::new(),
            api_version: "7.4".into(),
        }
    }
}

impl AzureConfig {
    pub fn validate(&self, auth_mode: &str, allow_private: bool) -> Result<(), String> {
        check_http_scheme(&self.vault_url, allow_private)?;
        if !self.token_endpoint.trim().is_empty() {
            check_http_scheme(&self.token_endpoint, allow_private)?;
        }
        match auth_mode {
            "client_credentials" => {
                if self.tenant_id.trim().is_empty() || self.client_id.trim().is_empty() {
                    return Err("client_credentials auth requires tenantId and clientId".into());
                }
            }
            "bearer_token" => {}
            _ => return Err("Azure authMode must be client_credentials or bearer_token".into()),
        }
        Ok(())
    }

    fn base(&self) -> String {
        self.vault_url.trim_end_matches('/').to_string()
    }

    fn token_url(&self) -> String {
        if self.token_endpoint.trim().is_empty() {
            format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                self.tenant_id.trim()
            )
        } else {
            self.token_endpoint.trim().to_string()
        }
    }
}

async fn bearer(
    cfg: &AzureConfig,
    auth_mode: &str,
    secret: &str,
    allow_private: bool,
) -> Result<String, ConnectorError> {
    if auth_mode == "bearer_token" {
        if secret.is_empty() {
            return Err(ConnectorError("Azure bearer token is missing".into()));
        }
        return Ok(secret.to_string());
    }
    let token_url = cfg.token_url();
    let client = pinned_client(&token_url, allow_private).await?;
    let res = client
        .post(&token_url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", cfg.client_id.trim()),
            ("client_secret", secret),
            ("scope", "https://vault.azure.net/.default"),
        ])
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Azure token request failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Azure token endpoint returned status {}",
            res.status()
        )));
    }
    let body: Value = res
        .json()
        .await
        .map_err(|e| ConnectorError(format!("Azure token response invalid JSON: {e}")))?;
    body.get("access_token")
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| ConnectorError("Azure token response missing access_token".into()))
}

pub async fn test(
    cfg: &AzureConfig,
    auth_mode: &str,
    secret: &str,
    allow_private: bool,
) -> Result<(), ConnectorError> {
    let token = bearer(cfg, auth_mode, secret, allow_private).await?;
    let url = format!(
        "{}/secrets?api-version={}&maxresults=1",
        cfg.base(),
        cfg.api_version
    );
    let client = pinned_client(&url, allow_private).await?;
    let res = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Azure Key Vault request failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Azure Key Vault returned status {}",
            res.status()
        )));
    }
    Ok(())
}

pub async fn fetch(
    cfg: &AzureConfig,
    auth_mode: &str,
    secret: &str,
    name: &str,
    key: Option<&str>,
    allow_private: bool,
) -> Result<String, ConnectorError> {
    let token = bearer(cfg, auth_mode, secret, allow_private).await?;
    let name = name.trim_start_matches('/');
    let url = format!(
        "{}/secrets/{name}?api-version={}",
        cfg.base(),
        cfg.api_version
    );
    let client = pinned_client(&url, allow_private).await?;
    let res = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| ConnectorError(format!("Azure Key Vault fetch failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "Azure Key Vault returned status {} for {name}",
            res.status()
        )));
    }
    let body: Value = res
        .json()
        .await
        .map_err(|e| ConnectorError(format!("Azure response invalid JSON: {e}")))?;
    let raw = body
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ConnectorError("Azure Key Vault response missing value".into()))?;
    extract_json_key(raw, key)
}
