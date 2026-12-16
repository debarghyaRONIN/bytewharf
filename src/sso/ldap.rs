//! Signing in against an LDAP directory: find the person's entry with a service account,
//! check their password by binding as them, and read their groups.

use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use serde::{Deserialize, Serialize};

use super::{AccountRules, ExternalIdentity};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LdapConfig {
    /// `ldap://host:389` or `ldaps://host:636`.
    pub url: String,
    /// Upgrade an `ldap://` connection with StartTLS.
    pub start_tls: bool,
    /// The service account that searches for people; empty searches anonymously.
    pub bind_dn: String,
    pub user_base: String,
    /// `{username}` is replaced by the escaped login name.
    pub user_filter: String,
    pub username_attribute: String,
    pub email_attribute: String,
    /// Where to look for groups; empty skips groups.
    pub group_base: String,
    /// `{dn}` is the person's entry, `{username}` their login name.
    pub group_filter: String,
    pub group_name_attribute: String,
    #[serde(flatten)]
    pub rules: AccountRules,
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            start_tls: false,
            bind_dn: String::new(),
            user_base: String::new(),
            user_filter: "(uid={username})".into(),
            username_attribute: "uid".into(),
            email_attribute: "mail".into(),
            group_base: String::new(),
            group_filter: "(member={dn})".into(),
            group_name_attribute: "cn".into(),
            rules: AccountRules::default(),
        }
    }
}

impl LdapConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("ldap://") || self.url.starts_with("ldaps://")) {
            return Err("LDAP URL must start with ldap:// or ldaps://".into());
        }
        if self.user_base.is_empty() {
            return Err("set the base DN to search for people under".into());
        }
        if !self.user_filter.contains("{username}") {
            return Err("the user filter must contain {username}".into());
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    /// The person was not found or the password was wrong.
    #[error("invalid credentials")]
    Invalid,
    #[error("LDAP: {0}")]
    Directory(String),
}

fn dir(e: impl std::fmt::Display) -> LdapError {
    LdapError::Directory(e.to_string())
}

fn first(entry: &SearchEntry, attr: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr))
        .and_then(|(_, v)| v.first().cloned())
}

/// Checks a username and password against the directory and returns who they are.
pub async fn authenticate(
    cfg: &LdapConfig,
    bind_password: &str,
    username: &str,
    password: &str,
) -> Result<ExternalIdentity, LdapError> {
    // An empty password would be an unauthenticated bind, which many servers accept.
    if password.is_empty() || username.is_empty() {
        return Err(LdapError::Invalid);
    }
    let settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(cfg.start_tls);
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .map_err(dir)?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(10));

    if !cfg.bind_dn.is_empty() {
        ldap.simple_bind(&cfg.bind_dn, bind_password)
            .await
            .map_err(dir)?
            .success()
            .map_err(|e| LdapError::Directory(format!("service account bind failed: {e}")))?;
    }
    let filter = cfg
        .user_filter
        .replace("{username}", &ldap_escape(username));
    let attrs = vec![
        cfg.username_attribute.as_str(),
        cfg.email_attribute.as_str(),
        "entryUUID",
        "objectGUID",
    ];
    let (entries, _) = ldap
        .search(&cfg.user_base, Scope::Subtree, &filter, attrs)
        .await
        .map_err(dir)?
        .success()
        .map_err(dir)?;
    // Zero or several matches both refuse: logging in as the wrong person is worse than not
    // logging in.
    if entries.len() != 1 {
        let _ = ldap.unbind().await;
        return Err(LdapError::Invalid);
    }
    let entry = SearchEntry::construct(entries.into_iter().next().unwrap());

    let bound = ldap
        .simple_bind(&entry.dn, password)
        .await
        .map_err(dir)?
        .success();
    if bound.is_err() {
        let _ = ldap.unbind().await;
        return Err(LdapError::Invalid);
    }

    let mut groups = Vec::new();
    if !cfg.group_base.is_empty() {
        // Search groups as the service account again: the person may not be allowed to.
        if !cfg.bind_dn.is_empty() {
            ldap.simple_bind(&cfg.bind_dn, bind_password)
                .await
                .map_err(dir)?
                .success()
                .map_err(dir)?;
        }
        let filter = cfg
            .group_filter
            .replace("{dn}", &ldap_escape(&entry.dn))
            .replace("{username}", &ldap_escape(username));
        let (found, _) = ldap
            .search(
                &cfg.group_base,
                Scope::Subtree,
                &filter,
                vec![cfg.group_name_attribute.as_str()],
            )
            .await
            .map_err(dir)?
            .success()
            .map_err(dir)?;
        for g in found {
            if let Some(name) = first(&SearchEntry::construct(g), &cfg.group_name_attribute) {
                groups.push(name);
            }
        }
    }
    let _ = ldap.unbind().await;

    Ok(ExternalIdentity {
        subject: first(&entry, "entryUUID")
            .or_else(|| first(&entry, "objectGUID"))
            .unwrap_or_else(|| entry.dn.to_lowercase()),
        username: first(&entry, &cfg.username_attribute).or_else(|| Some(username.to_string())),
        email: first(&entry, &cfg.email_attribute),
        groups,
    })
}
