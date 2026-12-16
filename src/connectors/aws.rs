//! AWS Secrets Manager connector with AWS Signature Version 4 signing.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{ConnectorError, check_http_scheme, extract_json_key, pinned_client};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AwsConfig {
    pub region: String,
    /// Optional custom endpoint URL (e.g., LocalStack or private endpoint).
    pub endpoint: String,
    pub access_key_id: String,
    pub session_token: String,
}

impl Default for AwsConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".into(),
            endpoint: String::new(),
            access_key_id: String::new(),
            session_token: String::new(),
        }
    }
}

impl AwsConfig {
    pub fn validate(&self, auth_mode: &str, allow_private: bool) -> Result<(), String> {
        if self.region.trim().is_empty()
            || !self
                .region
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err("invalid AWS region".into());
        }
        if !self.endpoint.trim().is_empty() {
            check_http_scheme(&self.endpoint, allow_private)?;
        }
        match auth_mode {
            "access_key" => {
                if self.access_key_id.trim().is_empty() {
                    return Err("access_key auth requires accessKeyId".into());
                }
            }
            "bearer_token" => {}
            _ => return Err("AWS authMode must be access_key or bearer_token".into()),
        }
        Ok(())
    }

    fn endpoint_url(&self) -> String {
        if self.endpoint.trim().is_empty() {
            format!("https://secretsmanager.{}.amazonaws.com/", self.region)
        } else {
            format!("{}/", self.endpoint.trim_end_matches('/'))
        }
    }
}

fn hmac_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sigv4_timestamps(now_secs: i64) -> (String, String) {
    let days = now_secs.div_euclid(86400);
    let secs = now_secs.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let h = secs / 3600;
    let min = (secs % 3600) / 60;
    let s = secs % 60;
    (
        format!("{year:04}{m:02}{d:02}"),
        format!("{year:04}{m:02}{d:02}T{h:02}{min:02}{s:02}Z"),
    )
}

async fn call_aws(
    cfg: &AwsConfig,
    auth_mode: &str,
    secret_key: &str,
    target: &str,
    payload: Value,
    allow_private: bool,
) -> Result<Value, ConnectorError> {
    let url = cfg.endpoint_url();
    let parsed = reqwest::Url::parse(&url).map_err(|e| ConnectorError(e.to_string()))?;
    let host = match (parsed.host_str(), parsed.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        _ => return Err(ConnectorError("AWS endpoint missing host".into())),
    };
    let body = payload.to_string();
    let client = pinned_client(&url, allow_private).await?;
    let mut req = client
        .post(&url)
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", target);

    if auth_mode == "bearer_token" {
        if secret_key.is_empty() {
            return Err(ConnectorError("AWS bearer token is missing".into()));
        }
        req = req.bearer_auth(secret_key);
    } else {
        if secret_key.is_empty() {
            return Err(ConnectorError("AWS secretAccessKey is missing".into()));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (date, amz_date) = sigv4_timestamps(now);
        let payload_hash = hex::encode(Sha256::digest(body.as_bytes()));
        let mut canonical_headers = format!(
            "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\n"
        );
        let mut signed_headers = "content-type;host;x-amz-date".to_string();
        if !cfg.session_token.is_empty() {
            canonical_headers.push_str(&format!("x-amz-security-token:{}\n", cfg.session_token));
            signed_headers.push_str(";x-amz-security-token");
            req = req.header("X-Amz-Security-Token", &cfg.session_token);
        }
        canonical_headers.push_str(&format!("x-amz-target:{target}\n"));
        signed_headers.push_str(";x-amz-target");

        let canonical_request =
            format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
        let scope = format!("{date}/{}/secretsmanager/aws4_request", cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let k_date = hmac_bytes(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
        let k_region = hmac_bytes(&k_date, cfg.region.as_bytes());
        let k_service = hmac_bytes(&k_region, b"secretsmanager");
        let k_signing = hmac_bytes(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_bytes(&k_signing, string_to_sign.as_bytes()));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            cfg.access_key_id
        );
        req = req
            .header("X-Amz-Date", amz_date)
            .header("Authorization", auth);
    }

    let res = req
        .body(body)
        .send()
        .await
        .map_err(|e| ConnectorError(format!("AWS Secrets Manager request failed: {e}")))?;
    if !res.status().is_success() {
        return Err(ConnectorError(format!(
            "AWS Secrets Manager returned status {}",
            res.status()
        )));
    }
    res.json()
        .await
        .map_err(|e| ConnectorError(format!("AWS response invalid JSON: {e}")))
}

pub async fn test(
    cfg: &AwsConfig,
    auth_mode: &str,
    secret_key: &str,
    allow_private: bool,
) -> Result<(), ConnectorError> {
    call_aws(
        cfg,
        auth_mode,
        secret_key,
        "secretsmanager.ListSecrets",
        json!({ "MaxResults": 1 }),
        allow_private,
    )
    .await?;
    Ok(())
}

pub async fn fetch(
    cfg: &AwsConfig,
    auth_mode: &str,
    secret_key: &str,
    secret_id: &str,
    key: Option<&str>,
    allow_private: bool,
) -> Result<String, ConnectorError> {
    let body = call_aws(
        cfg,
        auth_mode,
        secret_key,
        "secretsmanager.GetSecretValue",
        json!({ "SecretId": secret_id }),
        allow_private,
    )
    .await?;
    let raw = if let Some(s) = body.get("SecretString").and_then(|v| v.as_str()) {
        s.to_string()
    } else if let Some(b) = body.get("SecretBinary").and_then(|v| v.as_str()) {
        let bytes = STANDARD
            .decode(b)
            .map_err(|e| ConnectorError(format!("invalid AWS SecretBinary: {e}")))?;
        String::from_utf8(bytes)
            .map_err(|e| ConnectorError(format!("AWS SecretBinary is not UTF-8: {e}")))?
    } else {
        return Err(ConnectorError(
            "AWS response missing SecretString or SecretBinary".into(),
        ));
    };
    extract_json_key(&raw, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_format() {
        assert_eq!(
            sigv4_timestamps(1_797_416_430),
            ("20261216".into(), "20261216T102030Z".into())
        );
    }
}
