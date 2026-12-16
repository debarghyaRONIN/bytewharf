//! OpenID Connect and plain OAuth 2.0 sign-in: the authorization code flow with PKCE.
//!
//! The ID token comes straight from the provider's token endpoint over TLS, which OpenID
//! Connect Core (section 3.1.3.7) allows in place of checking its signature; its issuer,
//! audience, expiry and nonce are still checked. Plain OAuth 2.0 providers have no ID token,
//! so the person is read from their user-info endpoint with the access token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{AccountRules, ExternalIdentity, claim_strings};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OidcConfig {
    /// The issuer URL; OpenID Connect endpoints not given are discovered from it.
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub subject_claim: String,
    pub username_claim: String,
    pub email_claim: String,
    pub groups_claim: String,
    /// Refuse sign-ins whose `email_verified` claim is false.
    pub require_verified_email: bool,
    #[serde(flatten)]
    pub rules: AccountRules,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            scopes: Vec::new(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            userinfo_endpoint: String::new(),
            subject_claim: "sub".into(),
            username_claim: "preferred_username".into(),
            email_claim: "email".into(),
            groups_claim: "groups".into(),
            require_verified_email: false,
            rules: AccountRules::default(),
        }
    }
}

/// `oidc` or plain `oauth2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Oidc,
    OAuth2,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct OidcError(pub String);

fn err(e: impl std::fmt::Display) -> OidcError {
    OidcError(e.to_string())
}

/// Endpoints must use https, except on loopback or when private addresses are allowed (tests
/// and closed networks).
fn check_url(what: &str, url: &str, allow_insecure: bool) -> Result<(), OidcError> {
    let u = Url::parse(url).map_err(|e| err(format!("{what}: {e}")))?;
    match u.scheme() {
        "https" => Ok(()),
        "http"
            if allow_insecure
                || matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) =>
        {
            Ok(())
        }
        _ => Err(err(format!("{what} must be an https:// URL"))),
    }
}

impl OidcConfig {
    pub fn validate(&self, flavor: Flavor, allow_insecure: bool) -> Result<(), OidcError> {
        if self.client_id.is_empty() {
            return Err(err("set the client id"));
        }
        match flavor {
            Flavor::Oidc => check_url("issuer", &self.issuer, allow_insecure)?,
            Flavor::OAuth2 => {
                for (what, url) in [
                    ("authorization endpoint", &self.authorization_endpoint),
                    ("token endpoint", &self.token_endpoint),
                    ("user-info endpoint", &self.userinfo_endpoint),
                ] {
                    check_url(what, url, allow_insecure)?;
                }
            }
        }
        Ok(())
    }

    fn scopes(&self, flavor: Flavor) -> String {
        if !self.scopes.is_empty() {
            let mut s = self.scopes.clone();
            if flavor == Flavor::Oidc && !s.iter().any(|x| x == "openid") {
                s.insert(0, "openid".into());
            }
            return s.join(" ");
        }
        match flavor {
            Flavor::Oidc => "openid email profile".into(),
            Flavor::OAuth2 => String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub authorization: String,
    pub token: String,
    pub userinfo: Option<String>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
}

/// The provider's endpoints: as configured, or discovered from the issuer.
pub async fn endpoints(
    client: &reqwest::Client,
    cfg: &OidcConfig,
    flavor: Flavor,
    allow_insecure: bool,
) -> Result<Endpoints, OidcError> {
    let configured = !cfg.authorization_endpoint.is_empty() && !cfg.token_endpoint.is_empty();
    let ep = if flavor == Flavor::OAuth2 || configured {
        Endpoints {
            authorization: cfg.authorization_endpoint.clone(),
            token: cfg.token_endpoint.clone(),
            userinfo: Some(cfg.userinfo_endpoint.clone()).filter(|u| !u.is_empty()),
        }
    } else {
        let url = format!(
            "{}/.well-known/openid-configuration",
            cfg.issuer.trim_end_matches('/')
        );
        let d: Discovery = client
            .get(&url)
            .send()
            .await
            .map_err(err)?
            .error_for_status()
            .map_err(err)?
            .json()
            .await
            .map_err(|e| err(format!("discovery document: {e}")))?;
        if d.issuer.trim_end_matches('/') != cfg.issuer.trim_end_matches('/') {
            return Err(err("the discovery document names a different issuer"));
        }
        Endpoints {
            authorization: d.authorization_endpoint,
            token: d.token_endpoint,
            userinfo: Some(cfg.userinfo_endpoint.clone())
                .filter(|u| !u.is_empty())
                .or(d.userinfo_endpoint),
        }
    };
    check_url("authorization endpoint", &ep.authorization, allow_insecure)?;
    check_url("token endpoint", &ep.token, allow_insecure)?;
    if let Some(u) = &ep.userinfo {
        check_url("user-info endpoint", u, allow_insecure)?;
    }
    Ok(ep)
}

/// A random URL-safe value.
pub fn random_value() -> String {
    let mut b = [0u8; 32];
    rand::fill(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// The PKCE S256 challenge for a verifier.
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn authorize_url(
    ep: &Endpoints,
    cfg: &OidcConfig,
    flavor: Flavor,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> Result<String, OidcError> {
    let mut url = Url::parse(&ep.authorization).map_err(err)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &cfg.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("code_challenge", &challenge(verifier))
            .append_pair("code_challenge_method", "S256");
        let scopes = cfg.scopes(flavor);
        if !scopes.is_empty() {
            q.append_pair("scope", &scopes);
        }
        if flavor == Flavor::Oidc {
            q.append_pair("nonce", nonce);
        }
    }
    Ok(url.to_string())
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    id_token: Option<String>,
}

/// Exchanges the code for tokens and works out who signed in.
#[allow(clippy::too_many_arguments)]
pub async fn finish(
    client: &reqwest::Client,
    ep: &Endpoints,
    cfg: &OidcConfig,
    flavor: Flavor,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    nonce: &str,
    now_secs: i64,
) -> Result<ExternalIdentity, OidcError> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", cfg.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    if !client_secret.is_empty() {
        form.push(("client_secret", client_secret));
    }
    let res = client
        .post(&ep.token)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(err)?;
    if !res.status().is_success() {
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(err(format!(
            "token endpoint answered {status}: {}",
            body.chars().take(200).collect::<String>()
        )));
    }
    let tokens: TokenResponse = res
        .json()
        .await
        .map_err(|e| err(format!("token response: {e}")))?;

    let mut claims = serde_json::Map::new();
    if flavor == Flavor::Oidc {
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or_else(|| err("the provider sent no ID token"))?;
        claims = check_id_token(id_token, cfg, nonce, now_secs)?;
    }
    if let (Some(url), Some(access)) = (&ep.userinfo, &tokens.access_token) {
        let info: serde_json::Value = client
            .get(url)
            .bearer_auth(access)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(err)?
            .error_for_status()
            .map_err(err)?
            .json()
            .await
            .map_err(|e| err(format!("user-info response: {e}")))?;
        let serde_json::Value::Object(info) = info else {
            return Err(err("user-info response is not an object"));
        };
        if flavor == Flavor::Oidc && info.get("sub") != claims.get("sub") {
            return Err(err(
                "user-info is for a different subject than the ID token",
            ));
        }
        for (k, v) in info {
            claims.entry(k).or_insert(v);
        }
    } else if flavor == Flavor::OAuth2 {
        return Err(err("set the user-info endpoint"));
    }
    identity_from_claims(&claims, cfg)
}

/// Decodes an ID token's claims and checks issuer, audience, expiry and nonce.
pub fn check_id_token(
    token: &str,
    cfg: &OidcConfig,
    nonce: &str,
    now_secs: i64,
) -> Result<serde_json::Map<String, serde_json::Value>, OidcError> {
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(err("the ID token is not a JWT"));
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|_| err("the ID token is not valid base64"))?;
    let claims: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&bytes).map_err(|_| err("the ID token's claims are not JSON"))?;

    let iss = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
    if iss.trim_end_matches('/') != cfg.issuer.trim_end_matches('/') {
        return Err(err("the ID token is from a different issuer"));
    }
    let aud = claim_strings(claims.get("aud"));
    if !aud.iter().any(|a| a == &cfg.client_id) {
        return Err(err("the ID token is not for this client"));
    }
    if aud.len() > 1 && claims.get("azp").and_then(|v| v.as_str()) != Some(cfg.client_id.as_str()) {
        return Err(err("the ID token's authorized party is not this client"));
    }
    let exp = claims.get("exp").and_then(|v| v.as_i64()).unwrap_or(0);
    if exp + 60 < now_secs {
        return Err(err("the ID token has expired"));
    }
    if claims.get("nonce").and_then(|v| v.as_str()) != Some(nonce) {
        return Err(err("the ID token's nonce does not match this sign-in"));
    }
    Ok(claims)
}

fn claim_string(claims: &serde_json::Map<String, serde_json::Value>, name: &str) -> Option<String> {
    match claims.get(name)? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub fn identity_from_claims(
    claims: &serde_json::Map<String, serde_json::Value>,
    cfg: &OidcConfig,
) -> Result<ExternalIdentity, OidcError> {
    let subject = claim_string(claims, &cfg.subject_claim)
        .or_else(|| claim_string(claims, "sub"))
        .or_else(|| claim_string(claims, "id"))
        .ok_or_else(|| err("the provider sent no subject"))?;
    if cfg.require_verified_email
        && claims.get("email_verified") != Some(&serde_json::Value::Bool(true))
    {
        return Err(err("the provider has not verified this email address"));
    }
    Ok(ExternalIdentity {
        subject,
        username: claim_string(claims, &cfg.username_claim),
        email: claim_string(claims, &cfg.email_claim),
        groups: claim_strings(claims.get(&cfg.groups_claim)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jwt(claims: serde_json::Value) -> String {
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "bw".into(),
            ..Default::default()
        }
    }

    #[test]
    fn id_token_checks() {
        let good = json!({"iss": "https://idp.example/", "aud": "bw", "exp": 1000, "nonce": "n", "sub": "42",
            "preferred_username": "ann", "email": "ann@x.example", "groups": ["dev", "ops"]});
        let claims = check_id_token(&jwt(good.clone()), &cfg(), "n", 900).unwrap();
        let id = identity_from_claims(&claims, &cfg()).unwrap();
        assert_eq!(id.subject, "42");
        assert_eq!(id.username.as_deref(), Some("ann"));
        assert_eq!(id.groups, vec!["dev", "ops"]);

        let bad = |patch: serde_json::Value, now: i64| {
            let mut c = good.clone();
            for (k, v) in patch.as_object().unwrap() {
                c[k] = v.clone();
            }
            check_id_token(&jwt(c), &cfg(), "n", now).is_err()
        };
        assert!(bad(json!({"iss": "https://evil.example"}), 900));
        assert!(bad(json!({"aud": "other"}), 900));
        assert!(bad(json!({"aud": ["bw", "other"]}), 900));
        assert!(!bad(json!({"aud": ["bw", "other"], "azp": "bw"}), 900));
        assert!(bad(json!({"nonce": "m"}), 900));
        assert!(bad(json!({}), 2000));
        assert!(check_id_token("a.b", &cfg(), "n", 0).is_err());
    }

    #[test]
    fn urls() {
        let ep = Endpoints {
            authorization: "https://idp.example/auth?x=1".into(),
            token: "https://idp.example/token".into(),
            userinfo: None,
        };
        let u = authorize_url(
            &ep,
            &cfg(),
            Flavor::Oidc,
            "https://bw/cb",
            "st",
            "no",
            "ver",
        )
        .unwrap();
        assert!(u.starts_with("https://idp.example/auth?x=1&response_type=code&client_id=bw&redirect_uri=https%3A%2F%2Fbw%2Fcb&state=st"));
        assert!(u.contains("scope=openid+email+profile") && u.contains("nonce=no"));
        assert!(u.contains(&format!("code_challenge={}", challenge("ver"))));
        assert!(check_url("x", "http://idp.example", false).is_err());
        assert!(check_url("x", "http://127.0.0.1:9", false).is_ok());
        assert!(check_url("x", "http://idp.example", true).is_ok());
    }
}
