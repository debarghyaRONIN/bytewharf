//! External secret connectors: HashiCorp Vault, AWS Secrets Manager, and Azure Key Vault.
//!
//! Every outgoing request checks the target URL with [`crate::gitrepo::remote::resolve_url`]
//! and pins the HTTP client to the checked addresses without following redirects.

pub mod aws;
pub mod azure;
pub mod vault;

use std::time::Duration;

use serde_json::Value;

use crate::gitrepo::resolve_url;

const CONNECTOR_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConnectorError(pub String);

/// Builds an HTTP client pinned to the URL's resolved public addresses (unless `allow_private`).
pub(crate) async fn pinned_client(
    url: &str,
    allow_private: bool,
) -> Result<reqwest::Client, ConnectorError> {
    let resolved = resolve_url(url, allow_private)
        .await
        .map_err(ConnectorError)?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CONNECTOR_TIMEOUT)
        .user_agent("Bytewharf-Connector/1");
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
        .build()
        .map_err(|e| ConnectorError(format!("http client: {e}")))
}

/// Splits `secret-name#json_key` into `(secret_name, Some("json_key"))`.
pub fn parse_external_ref(raw: &str) -> (&str, Option<&str>) {
    match raw.trim().split_once('#') {
        Some((path, key)) if !key.trim().is_empty() => (path.trim(), Some(key.trim())),
        _ => (raw.trim(), None),
    }
}

/// Extracts a field from a JSON secret string when `#key` is given.
pub(crate) fn extract_json_key(raw: &str, key: Option<&str>) -> Result<String, ConnectorError> {
    let Some(key) = key else {
        return Ok(raw.to_string());
    };
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|_| ConnectorError(format!("secret is not JSON, cannot read key {key:?}")))?;
    let val = parsed
        .get(key)
        .ok_or_else(|| ConnectorError(format!("key {key:?} not found in secret")))?;
    match val {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Ok(val.to_string()),
    }
}

/// Checks a connector's configuration and returns the normalized JSON value.
pub fn validate_config(
    kind: &str,
    auth_mode: &str,
    config: &Value,
    allow_private: bool,
) -> Result<Value, String> {
    match kind {
        "vault" => {
            let c: vault::VaultConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid Vault config: {e}"))?;
            c.validate(auth_mode, allow_private)?;
            serde_json::to_value(c).map_err(|e| e.to_string())
        }
        "aws_secrets_manager" => {
            let c: aws::AwsConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid AWS Secrets Manager config: {e}"))?;
            c.validate(auth_mode, allow_private)?;
            serde_json::to_value(c).map_err(|e| e.to_string())
        }
        "azure_key_vault" => {
            let c: azure::AzureConfig = serde_json::from_value(config.clone())
                .map_err(|e| format!("invalid Azure Key Vault config: {e}"))?;
            c.validate(auth_mode, allow_private)?;
            serde_json::to_value(c).map_err(|e| e.to_string())
        }
        _ => Err("connector kind must be vault, aws_secrets_manager or azure_key_vault".into()),
    }
}

/// Tests authentication and connectivity against the configured secret backend.
pub async fn test_connector(
    kind: &str,
    auth_mode: &str,
    config: &Value,
    secret: &str,
    allow_private: bool,
) -> Result<(), ConnectorError> {
    match kind {
        "vault" => {
            let c: vault::VaultConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid Vault config: {e}")))?;
            vault::test(&c, auth_mode, secret, allow_private).await
        }
        "aws_secrets_manager" => {
            let c: aws::AwsConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid AWS config: {e}")))?;
            aws::test(&c, auth_mode, secret, allow_private).await
        }
        "azure_key_vault" => {
            let c: azure::AzureConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid Azure config: {e}")))?;
            azure::test(&c, auth_mode, secret, allow_private).await
        }
        _ => Err(ConnectorError("unknown connector kind".into())),
    }
}

/// Fetches a secret value from the external backend.
pub async fn fetch_secret(
    kind: &str,
    auth_mode: &str,
    config: &Value,
    secret: &str,
    external_ref: &str,
    allow_private: bool,
) -> Result<String, ConnectorError> {
    let (path, key) = parse_external_ref(external_ref);
    if path.is_empty() {
        return Err(ConnectorError("external secret reference is empty".into()));
    }
    match kind {
        "vault" => {
            let c: vault::VaultConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid Vault config: {e}")))?;
            vault::fetch(&c, auth_mode, secret, path, key, allow_private).await
        }
        "aws_secrets_manager" => {
            let c: aws::AwsConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid AWS config: {e}")))?;
            aws::fetch(&c, auth_mode, secret, path, key, allow_private).await
        }
        "azure_key_vault" => {
            let c: azure::AzureConfig = serde_json::from_value(config.clone())
                .map_err(|e| ConnectorError(format!("invalid Azure config: {e}")))?;
            azure::fetch(&c, auth_mode, secret, path, key, allow_private).await
        }
        _ => Err(ConnectorError("unknown connector kind".into())),
    }
}

pub(crate) fn check_http_scheme(url: &str, allow_private: bool) -> Result<(), String> {
    let u = reqwest::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    match u.scheme() {
        "https" => Ok(()),
        "http"
            if allow_private
                || matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) =>
        {
            Ok(())
        }
        _ => Err("URL must start with https://".into()),
    }
}
