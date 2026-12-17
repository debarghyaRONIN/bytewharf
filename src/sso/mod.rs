//! Signing in through other identity systems: OpenID Connect, OAuth 2.0, SAML 2.0 and LDAP.
//!
//! Each provider turns a sign-in into an [`ExternalIdentity`]; the server then finds or
//! creates the linked account and starts a session.

pub mod ldap;
pub mod oidc;
pub mod saml;
pub mod xml;

use serde::{Deserialize, Serialize};

/// Who a provider says signed in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalIdentity {
    /// The provider's stable id for the person.
    pub subject: String,
    pub username: Option<String>,
    pub email: Option<String>,
    /// Group names the provider sent.
    pub groups: Vec<String>,
}

/// Settings every kind of provider shares: what to do with the identities it sends.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccountRules {
    /// Create an account the first time someone signs in.
    pub auto_create: bool,
    /// Only accept these email domains (empty: any).
    pub allowed_domains: Vec<String>,
    /// Make group membership follow the provider's groups (for groups linked to it).
    pub sync_groups: bool,
    /// Create linked groups for group names the provider sends.
    pub create_groups: bool,
    /// The first time someone signs in, link them to the existing account with the same email
    /// address, if there is one. Only for providers whose email addresses are trusted.
    pub link_by_email: bool,
}

impl Default for AccountRules {
    fn default() -> Self {
        Self {
            auto_create: true,
            allowed_domains: Vec::new(),
            sync_groups: false,
            create_groups: false,
            link_by_email: false,
        }
    }
}

impl AccountRules {
    /// Whether an email address passes the allowed-domains rule.
    pub fn email_allowed(&self, email: Option<&str>) -> bool {
        if self.allowed_domains.is_empty() {
            return true;
        }
        let Some(domain) = email.and_then(|e| e.rsplit_once('@')).map(|(_, d)| d) else {
            return false;
        };
        self.allowed_domains
            .iter()
            .any(|d| d.trim_start_matches('@').eq_ignore_ascii_case(domain))
    }
}

/// A username made from what the provider sent: lowercase, only the characters usernames
/// allow, never empty.
pub fn username_from(id: &ExternalIdentity) -> String {
    let base = id
        .username
        .clone()
        .or_else(|| {
            id.email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .map(str::to_string)
        })
        .unwrap_or_else(|| id.subject.clone());
    let mut name: String = base
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    name = name.trim_start_matches(['.', '-', '_']).to_string();
    while name.contains("..") {
        name = name.replace("..", ".");
    }
    name.truncate(63);
    // Usernames may not end in ".git" (see `valid_slug`).
    while let Some(stem) = name.strip_suffix(".git") {
        name = stem.to_string();
    }
    if name.is_empty() { "user".into() } else { name }
}

/// Reads a string or a list of strings from a JSON claim.
pub fn claim_strings(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_cleaned() {
        let id = |u: Option<&str>, e: Option<&str>| ExternalIdentity {
            subject: "S-1".into(),
            username: u.map(Into::into),
            email: e.map(Into::into),
            groups: vec![],
        };
        assert_eq!(username_from(&id(Some("Jane Doe"), None)), "jane-doe");
        assert_eq!(username_from(&id(None, Some("x.y@corp.example"))), "x.y");
        assert_eq!(username_from(&id(None, None)), "s-1");
        assert_eq!(username_from(&id(Some("..."), None)), "user");
        assert_eq!(username_from(&id(Some("repo.git"), None)), "repo");
        assert!(crate::server::valid_slug(&username_from(&id(
            Some(format!("{}é", "a".repeat(62)).as_str()),
            None
        ))));
    }

    #[test]
    fn domains() {
        let r = AccountRules {
            allowed_domains: vec!["corp.example".into()],
            ..Default::default()
        };
        assert!(r.email_allowed(Some("a@CORP.example")));
        assert!(!r.email_allowed(Some("a@evil.example")));
        assert!(!r.email_allowed(None));
        assert!(AccountRules::default().email_allowed(None));
    }
}
