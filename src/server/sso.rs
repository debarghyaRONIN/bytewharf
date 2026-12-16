//! Sign-in providers: their administration, and the browser flows that sign people in
//! through them (OpenID Connect and OAuth 2.0 redirects, SAML posts). LDAP signs in through
//! the password form (see identity.rs).

use crate::auth::hash_token;
use axum::Form;
use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, require_user};
use super::identity::{provider_summary, require_org};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::sso::ldap::LdapConfig;
use crate::sso::oidc::{self, Flavor, OidcConfig};
use crate::sso::saml::{self, SamlConfig, ServiceProvider};
use crate::sso::{AccountRules, ExternalIdentity, username_from};
use crate::store::{Provider, ProviderInput, SsoState, StoreError, User, now_millis};

const SECRET_CONTEXT: &str = "sso-provider-secret";
/// How long a sign-in may take at the provider.
const STATE_TTL_MS: i64 = 10 * 60 * 1000;

pub(super) fn provider_secret(state: &AppState, p: &Provider) -> ApiResult<String> {
    match &p.secret {
        Some(sealed) if !sealed.is_empty() => {
            let plain = state
                .secrets
                .open(sealed, SECRET_CONTEXT)
                .map_err(ApiError::internal)?;
            String::from_utf8(plain).map_err(ApiError::internal)
        }
        _ => Ok(String::new()),
    }
}

/// Finds or creates the account for an identity a provider vouched for, and brings its
/// synced groups up to date.
pub(super) async fn resolve_identity(
    state: &AppState,
    provider: &Provider,
    rules: &AccountRules,
    id: ExternalIdentity,
) -> Result<User, String> {
    let internal = |e: StoreError| {
        tracing::error!("sign-in: {e}");
        "internal error".to_string()
    };
    if !rules.email_allowed(id.email.as_deref()) {
        return Err("your email domain may not sign in here".into());
    }
    let user = match state
        .store
        .identity_user(provider.id, id.subject.clone())
        .await
    {
        Ok(u) => u,
        Err(StoreError::NotFound) => {
            let existing = match (&id.email, rules.link_by_email) {
                (Some(email), true) => state.store.user_by_login(email.clone()).await.ok(),
                _ => None,
            }
            .filter(|u| {
                id.email
                    .as_deref()
                    .is_some_and(|e| u.email.eq_ignore_ascii_case(e))
            });
            // A provider vouching for an email must not be enough to take over a site admin
            // or an account protected by a second factor: those link from their own settings.
            if existing
                .as_ref()
                .is_some_and(|u| u.is_admin || u.two_factor)
            {
                return Err(
                    "an account with your email exists; sign in to it and link this provider from your settings"
                        .into(),
                );
            }
            let user = match existing {
                Some(u) => {
                    if u.source == "local" {
                        state
                            .store
                            .reset_local_credentials(u.id)
                            .await
                            .map_err(internal)?;
                    }
                    u
                }
                None if !rules.auto_create => {
                    return Err(
                        "no account is linked to this identity; ask an admin to create one".into(),
                    );
                }
                None => {
                    let username = username_from(&id);
                    let email = id
                        .email
                        .clone()
                        .unwrap_or_else(|| format!("{username}@{}.invalid", provider.slug));
                    match state
                        .store
                        .create_external_user(username.clone(), email, provider.slug.clone())
                        .await
                    {
                        Ok(u) => u,
                        Err(StoreError::Conflict) => {
                            return Err(format!(
                                "an account named {username} or with your email already exists; sign in to it and link this provider from your settings"
                            ));
                        }
                        Err(e) => return Err(internal(e)),
                    }
                }
            };
            state
                .store
                .link_identity(provider.id, id.subject.clone(), user.id)
                .await
                .map_err(internal)?;
            user
        }
        Err(e) => return Err(internal(e)),
    };
    if user.disabled {
        return Err("this account is disabled".into());
    }
    if rules.sync_groups {
        state
            .store
            .sync_provider_groups(user.id, provider.id, id.groups, rules.create_groups)
            .await
            .map_err(internal)?;
    }
    Ok(user)
}

fn rules_of(p: &Provider) -> AccountRules {
    serde_json::from_value(p.config.clone()).unwrap_or_default()
}

fn flavor(p: &Provider) -> Option<Flavor> {
    match p.kind.as_str() {
        "oidc" => Some(Flavor::Oidc),
        "oauth2" => Some(Flavor::OAuth2),
        _ => None,
    }
}

fn urls(state: &AppState, slug: &str) -> (String, ServiceProvider) {
    let base = format!("{}/api/v1/sso/{slug}", state.config.base_url);
    (
        format!("{base}/callback"),
        ServiceProvider {
            entity_id: format!("{base}/metadata"),
            acs_url: format!("{base}/acs"),
        },
    )
}

fn service_provider(state: &AppState, p: &Provider, cfg: &SamlConfig) -> ServiceProvider {
    let (_, mut sp) = urls(state, &p.slug);
    if !cfg.sp_entity_id.is_empty() {
        sp.entity_id = cfg.sp_entity_id.clone();
    }
    sp
}

// ---------------------------------------------------------------------------------------------
// Administration

/// Checks a provider's settings for its kind and returns them normalized.
fn check_config(state: &AppState, kind: &str, config: &Value) -> ApiResult<Value> {
    let bad = |e: String| ApiError::bad_request(e);
    let allow_insecure = state.config.remotes_allow_private;
    let value = match kind {
        "oidc" | "oauth2" => {
            let c: OidcConfig = serde_json::from_value(config.clone())
                .map_err(|e| bad(format!("invalid settings: {e}")))?;
            let f = if kind == "oidc" {
                Flavor::Oidc
            } else {
                Flavor::OAuth2
            };
            c.validate(f, allow_insecure).map_err(|e| bad(e.0))?;
            serde_json::to_value(c)
        }
        "saml" => {
            let c: SamlConfig = serde_json::from_value(config.clone())
                .map_err(|e| bad(format!("invalid settings: {e}")))?;
            c.validate().map_err(bad)?;
            serde_json::to_value(c)
        }
        "ldap" => {
            let c: LdapConfig = serde_json::from_value(config.clone())
                .map_err(|e| bad(format!("invalid settings: {e}")))?;
            c.validate().map_err(bad)?;
            serde_json::to_value(c)
        }
        _ => return Err(bad("kind must be oidc, oauth2, saml or ldap".into())),
    };
    value.map_err(ApiError::internal)
}

fn admin_view(state: &AppState, p: &Provider) -> Value {
    let (callback, sp) = urls(state, &p.slug);
    json!({
        "id": p.id,
        "slug": p.slug,
        "name": p.name,
        "kind": p.kind,
        "config": p.config,
        "hasSecret": p.has_secret,
        "enabled": p.enabled,
        "createdAt": p.created_at,
        // What to register at the provider.
        "redirectUri": callback,
        "acsUrl": sp.acs_url,
        "spEntityId": sp.entity_id,
    })
}

pub async fn list_providers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<Value>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(
        state
            .store
            .list_providers()
            .await?
            .iter()
            .map(|p| admin_view(&state, p))
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderBody {
    slug: String,
    name: String,
    kind: String,
    #[serde(default)]
    config: Value,
    /// The client secret or bind password; left out keeps the stored one, "" clears it.
    #[serde(default)]
    secret: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

fn provider_input(state: &AppState, body: ProviderBody) -> ApiResult<ProviderInput> {
    let slug = body.slug.trim().to_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "provider ids are 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    let name = body.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("names are 1-100 characters"));
    }
    let config = check_config(state, &body.kind, &body.config)?;
    Ok(ProviderInput {
        slug,
        name,
        kind: body.kind,
        config,
        secret: body
            .secret
            .map(|s| state.secrets.seal(s.as_bytes(), SECRET_CONTEXT)),
        enabled: body.enabled,
    })
}

fn provider_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "a provider with that id exists")
        }
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "provider not found"),
        other => other.into(),
    }
}

pub async fn create_provider(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(body): JsonBody<ProviderBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let input = provider_input(&state, body)?;
    let p = state
        .store
        .save_provider(None, input)
        .await
        .map_err(provider_error)?;
    Ok((StatusCode::CREATED, Json(admin_view(&state, &p))))
}

pub async fn update_provider(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(body): JsonBody<ProviderBody>,
) -> ApiResult<Json<Value>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let existing = state.store.provider(id).await.map_err(provider_error)?;
    if existing.kind != body.kind {
        return Err(ApiError::bad_request("a provider's kind cannot change"));
    }
    let input = provider_input(&state, body)?;
    let p = state
        .store
        .save_provider(Some(id), input)
        .await
        .map_err(provider_error)?;
    Ok(Json(admin_view(&state, &p)))
}

pub async fn delete_provider(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state
        .store
        .delete_provider(id)
        .await
        .map_err(provider_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// What the sign-in page shows: the providers people can be sent to, and whether passwords
/// are accepted.
pub async fn public_providers(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let providers: Vec<Value> = state
        .store
        .list_providers()
        .await?
        .iter()
        .filter(|p| p.enabled && p.kind != "ldap")
        .map(provider_summary)
        .collect();
    let settings = state.settings.get().await;
    Ok(Json(json!({
        "providers": providers,
        "settings": super::settings::public_view(&settings),
    })))
}

// ---------------------------------------------------------------------------------------------
// Browser flows

/// Sends the browser back to the sign-in page with a message.
fn back_to_login(message: &str) -> Response {
    let mut url = reqwest::Url::parse("http://x/login").expect("valid");
    url.query_pairs_mut().append_pair("ssoError", message);
    let path = format!("/login?{}", url.query().unwrap_or(""));
    Redirect::to(&path).into_response()
}

fn safe_next(next: &str) -> String {
    if next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/\\") {
        next.to_string()
    } else {
        "/".into()
    }
}

#[derive(Deserialize)]
pub struct StartQuery {
    next: Option<String>,
    /// Link the provider to the signed-in account instead of signing in.
    link: Option<bool>,
}

pub async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    Query(q): Query<StartQuery>,
) -> Response {
    match start_inner(&state, &user, &slug, q).await {
        Ok(r) => r,
        Err(e) => back_to_login(e.message()),
    }
}

async fn start_inner(
    state: &AppState,
    user: &CurrentUser,
    slug: &str,
    q: StartQuery,
) -> ApiResult<Response> {
    let p = state
        .store
        .provider_by_slug(slug.to_string())
        .await
        .ok()
        .filter(|p| p.enabled && p.kind != "ldap")
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "unknown sign-in provider"))?;
    let next = if q.link == Some(true) {
        format!("link:{}", require_user(user)?.id)
    } else {
        safe_next(q.next.as_deref().unwrap_or("/"))
    };
    let state_value = oidc::random_value();
    let nonce = oidc::random_value();
    let verifier = oidc::random_value();
    let (callback, _) = urls(state, &p.slug);

    if let Some(f) = flavor(&p) {
        let cfg: OidcConfig = serde_json::from_value(p.config.clone()).unwrap_or_default();
        let ep = oidc::endpoints(&state.http, &cfg, f, state.config.remotes_allow_private)
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.0))?;
        let url = oidc::authorize_url(&ep, &cfg, f, &callback, &state_value, &nonce, &verifier)
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.0))?;
        save_state(state, &p, &state_value, nonce, verifier, next).await?;
        let mut res = Redirect::to(&url).into_response();
        if let Some(c) = binding_cookie(state, &state_value, false)
            && let Ok(v) = c.parse()
        {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
        return Ok(res);
    }
    // SAML: the request's ID is the state, and RelayState carries it too.
    let cfg: SamlConfig = serde_json::from_value(p.config.clone()).unwrap_or_default();
    let sp = service_provider(state, &p, &cfg);
    let request_id = format!("_{}", hex::encode(&state_value.as_bytes()[..20]));
    let request = saml::authn_request(&cfg, &sp, &request_id, now_millis() / 1000);
    save_state(state, &p, &request_id, nonce, verifier, next).await?;
    let mut res = (
        [(header::CACHE_CONTROL, "no-store")],
        Html(saml::post_form(
            &cfg.idp_sso_url,
            "SAMLRequest",
            &request,
            &request_id,
        )),
    )
        .into_response();
    if let Some(c) = binding_cookie(state, &request_id, true)
        && let Ok(v) = c.parse()
    {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    Ok(res)
}

/// Cookie that ties a pending sign-in to the browser that started it, so a sign-in (or an
/// identity link) started by someone else cannot be completed in this browser.
const BINDING_COOKIE: &str = "bw_sso";

fn binding_cookie(state: &AppState, key: &str, saml: bool) -> Option<String> {
    let secure = state.config.base_url.starts_with("https://");
    // SAML responses arrive as a cross-site POST, which carries only SameSite=None cookies, and
    // browsers accept those only over HTTPS.
    let same_site = match (saml, secure) {
        (false, _) => "Lax",
        (true, true) => "None",
        (true, false) => return None,
    };
    Some(format!(
        "{BINDING_COOKIE}={}; Path=/api/v1/sso; Max-Age={}; HttpOnly; SameSite={same_site}{}",
        hash_token(key),
        STATE_TTL_MS / 1000,
        if secure { "; Secure" } else { "" }
    ))
}

/// Whether the request's binding cookie matches the pending sign-in `key`.
fn bound_to_browser(headers: &HeaderMap, key: &str) -> bool {
    let want = hash_token(key);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .any(|(name, value)| {
            name == BINDING_COOKIE
                && value.len() == want.len()
                && value
                    .bytes()
                    .zip(want.bytes())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        })
}

async fn save_state(
    state: &AppState,
    p: &Provider,
    key: &str,
    nonce: String,
    verifier: String,
    next: String,
) -> ApiResult<()> {
    state
        .store
        .create_sso_state(SsoState {
            state: key.to_string(),
            provider_id: p.id,
            nonce,
            verifier,
            next,
            expires_at: now_millis() + STATE_TTL_MS,
        })
        .await?;
    Ok(())
}

/// Takes the pending sign-in `key` for provider `slug`.
async fn take_state(
    state: &AppState,
    slug: &str,
    key: &str,
) -> Result<(Provider, SsoState), String> {
    let pending = state
        .store
        .take_sso_state(key.to_string())
        .await
        .map_err(|_| "this sign-in has expired or was already used; start again".to_string())?;
    let p = state
        .store
        .provider(pending.provider_id)
        .await
        .map_err(|_| "unknown sign-in provider".to_string())?;
    if !p.slug.eq_ignore_ascii_case(slug) || !p.enabled {
        return Err("this sign-in belongs to another provider".into());
    }
    Ok((p, pending))
}

/// Signs the person in (or links the identity) and sends them on.
async fn complete(
    state: &AppState,
    p: &Provider,
    pending: &SsoState,
    identity: ExternalIdentity,
    headers: &HeaderMap,
) -> Response {
    let ip = super::audit::client_ip(headers);
    if let Some(user_id) = pending.next.strip_prefix("link:") {
        let Ok(user_id) = user_id.parse::<i64>() else {
            return back_to_login("invalid sign-in");
        };
        return match state
            .store
            .link_identity(p.id, identity.subject.clone(), user_id)
            .await
        {
            Ok(()) => Redirect::to("/settings?linked=1").into_response(),
            Err(StoreError::Conflict) => {
                Redirect::to("/settings?linkError=that+identity+is+already+linked+to+an+account")
                    .into_response()
            }
            Err(e) => ApiError::from(e).into_response(),
        };
    }
    let user = match resolve_identity(state, p, &rules_of(p), identity).await {
        Ok(u) => u,
        Err(e) => return back_to_login(&e),
    };
    super::audit::record_login(state, &user, "auth.login", &ip, &format!("sso:{}", p.slug)).await;
    match super::identity::begin_session(state, &user, StatusCode::OK).await {
        Ok(res) => {
            let cookie = res.headers().get(header::SET_COOKIE).cloned();
            let mut r = Redirect::to(&safe_next(&pending.next)).into_response();
            if let Some(c) = cookie {
                r.headers_mut().insert(header::SET_COOKIE, c);
            }
            r
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Where OpenID Connect and OAuth 2.0 providers send the browser back.
pub async fn callback(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if let Some(e) = q.error {
        let msg = q.error_description.unwrap_or(e);
        return back_to_login(&format!("the provider refused: {msg}"));
    }
    let (Some(code), Some(key)) = (q.code, q.state) else {
        return back_to_login("the provider sent an incomplete answer");
    };
    if !bound_to_browser(&headers, &key) {
        return back_to_login("this sign-in was started in another browser; start again");
    }
    let (p, pending) = match take_state(&state, &slug, &key).await {
        Ok(x) => x,
        Err(e) => return back_to_login(&e),
    };
    let Some(f) = flavor(&p) else {
        return back_to_login("unknown sign-in provider");
    };
    let cfg: OidcConfig = serde_json::from_value(p.config.clone()).unwrap_or_default();
    let secret = match provider_secret(&state, &p) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let (redirect_uri, _) = urls(&state, &p.slug);
    let allow = state.config.remotes_allow_private;
    let identity = async {
        let ep = oidc::endpoints(&state.http, &cfg, f, allow).await?;
        oidc::finish(
            &state.http,
            &ep,
            &cfg,
            f,
            &secret,
            &code,
            &redirect_uri,
            &pending.verifier,
            &pending.nonce,
            now_millis() / 1000,
        )
        .await
    }
    .await;
    match identity {
        Ok(id) => complete(&state, &p, &pending, id, &headers).await,
        Err(e) => {
            tracing::warn!(provider = p.slug, "sign-in failed: {}", e.0);
            back_to_login(&format!("sign-in failed: {}", e.0))
        }
    }
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState", default)]
    _relay_state: Option<String>,
}

/// The SAML assertion consumer service: identity providers post responses here.
pub async fn acs(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Response {
    let request_id = match saml::in_response_to(&form.saml_response) {
        Ok(id) => id,
        Err(e) => return back_to_login(&e.0),
    };
    if state.config.base_url.starts_with("https://") && !bound_to_browser(&headers, &request_id) {
        return back_to_login("this sign-in was started in another browser; start again");
    }
    let (p, pending) = match take_state(&state, &slug, &request_id).await {
        Ok(x) => x,
        Err(e) => return back_to_login(&e),
    };
    if p.kind != "saml" {
        return back_to_login("unknown sign-in provider");
    }
    let cfg: SamlConfig = serde_json::from_value(p.config.clone()).unwrap_or_default();
    let sp = service_provider(&state, &p, &cfg);
    match saml::consume(
        &cfg,
        &sp,
        &form.saml_response,
        &request_id,
        now_millis() / 1000,
    ) {
        Ok(id) => complete(&state, &p, &pending, id, &headers).await,
        Err(e) => {
            tracing::warn!(provider = p.slug, "SAML sign-in failed: {}", e.0);
            back_to_login(&format!("sign-in failed: {}", e.0))
        }
    }
}

/// Service provider metadata, to register this server with an identity provider.
pub async fn metadata(State(state): State<AppState>, Path(slug): Path<String>) -> Response {
    let Some(p) = state
        .store
        .provider_by_slug(slug)
        .await
        .ok()
        .filter(|p| p.kind == "saml")
    else {
        return (StatusCode::NOT_FOUND, "no such SAML provider").into_response();
    };
    let cfg: SamlConfig = serde_json::from_value(p.config.clone()).unwrap_or_default();
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        saml::metadata(&service_provider(&state, &p, &cfg)),
    )
        .into_response()
}
