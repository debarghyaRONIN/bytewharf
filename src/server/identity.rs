//! Signing in (passwords, two-factor authentication, LDAP), sessions, and administering
//! accounts, roles, groups, resource groups and role bindings.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::{Perm, Perms, Scope};
use crate::auth::{
    self, AuthError, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, hash_password, hash_token, new_token,
};
use crate::store::{
    Binding, Group, GroupMember, LinkedIdentity, Provider, ResourceGroup, RoleDef, SessionInfo,
    StoreError, Subject, User, now_millis,
};
use crate::totp;

/// How long someone has to enter their second factor after their password.
const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;

/// Checks the caller holds an organization permission, and returns them.
pub(super) async fn require_org(
    state: &AppState,
    user: &CurrentUser,
    perm: Perm,
) -> ApiResult<User> {
    let u = require_user(user)?;
    if !state.auth.org_perms(u).await?.has(perm) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("you need the {} permission", perm.key()),
        ));
    }
    Ok(u.clone())
}

/// Starts a session for a user and answers with it set as a cookie.
pub(super) async fn begin_session(
    state: &AppState,
    user: &User,
    status: StatusCode,
) -> ApiResult<Response> {
    let ttl = state.settings.get().await.session_ms();
    let (token, hash) = new_token("");
    state
        .store
        .create_session(hash, user.id, now_millis() + ttl)
        .await?;
    let cookie = super::session_cookie_header(
        &token,
        ttl / 1000,
        state.config.base_url.starts_with("https://"),
    );
    Ok((status, [(header::SET_COOKIE, cookie)], Json(user.clone())).into_response())
}

// ---------------------------------------------------------------------------------------------
// Signing in

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginInput {
    login: String,
    password: String,
}

/// Signs in with a password: a Bytewharf account's, or an LDAP directory's. Accounts with
/// two-factor authentication get a ticket to finish with instead of a session.
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<LoginInput>,
) -> ApiResult<Response> {
    let login = input.login.trim().to_string();
    let ip = super::audit::client_ip(&headers);
    let account_key = format!("login:{}", login.to_lowercase());
    let address_key = format!("ip:{ip}");
    if state
        .limiter
        .blocked(&account_key, super::ratelimit::ACCOUNT_LIMIT)
        || state
            .limiter
            .blocked(&address_key, super::ratelimit::ADDRESS_LIMIT)
    {
        return Err(super::ratelimit::too_many());
    }
    let settings = state.settings.get().await;
    match state.auth.check_login(&login, &input.password).await {
        Ok(user) => {
            state.limiter.clear(&account_key);
            if settings.password_login == "admins" && !user.is_admin {
                super::audit::record_login(&state, &user, "auth.login.refused", &ip, "local").await;
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "sign in with your organization's sign-in provider",
                ));
            }
            return finish_first_factor(&state, user, &ip, "local").await;
        }
        Err(AuthError::Invalid) => {}
        Err(e) => return Err(e.into()),
    }
    for provider in state.store.list_providers().await? {
        if provider.kind != "ldap" || !provider.enabled {
            continue;
        }
        let Ok(cfg) =
            serde_json::from_value::<crate::sso::ldap::LdapConfig>(provider.config.clone())
        else {
            continue;
        };
        let secret = super::sso::provider_secret(&state, &provider)?;
        match crate::sso::ldap::authenticate(&cfg, &secret, &login, &input.password).await {
            Ok(identity) => {
                state.limiter.clear(&account_key);
                let user = super::sso::resolve_identity(&state, &provider, &cfg.rules, identity)
                    .await
                    .map_err(|e| ApiError::new(StatusCode::FORBIDDEN, e))?;
                return finish_first_factor(&state, user, &ip, &provider.slug).await;
            }
            Err(crate::sso::ldap::LdapError::Invalid) => {}
            Err(e) => tracing::warn!(provider = provider.slug, "LDAP sign-in failed: {e}"),
        }
    }
    state.limiter.fail(&account_key);
    state.limiter.fail(&address_key);
    super::audit::record(
        &state,
        None,
        "auth.login.failed",
        &login,
        None,
        &ip,
        401,
        json!({}),
    )
    .await;
    Err(ApiError::new(
        StatusCode::UNAUTHORIZED,
        "wrong username or password",
    ))
}

async fn finish_first_factor(
    state: &AppState,
    user: User,
    ip: &str,
    method: &str,
) -> ApiResult<Response> {
    if user.two_factor {
        let (ticket, hash) = new_token("");
        state
            .store
            .create_login_challenge(hash, user.id, now_millis() + CHALLENGE_TTL_MS)
            .await?;
        return Ok(Json(json!({ "twoFactorRequired": true, "ticket": ticket })).into_response());
    }
    super::audit::record_login(state, &user, "auth.login", ip, method).await;
    begin_session(state, &user, StatusCode::OK).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondFactorInput {
    ticket: String,
    /// A six-digit code, or one of the recovery codes.
    code: String,
}

/// Checks a code against a user's TOTP secret or recovery codes, using it up.
async fn check_second_factor(state: &AppState, user: &User, code: &str) -> ApiResult<bool> {
    let key = format!("code:{}", user.id);
    if state.limiter.blocked(&key, super::ratelimit::CODE_LIMIT) {
        return Err(super::ratelimit::too_many());
    }
    let ok = check_second_factor_inner(state, user, code).await?;
    if ok {
        state.limiter.clear(&key);
    } else {
        state.limiter.fail(&key);
    }
    Ok(ok)
}

async fn check_second_factor_inner(state: &AppState, user: &User, code: &str) -> ApiResult<bool> {
    let code = code.trim();
    if code.contains('-') {
        return Ok(state
            .store
            .use_recovery_code(user.id, hash_token(&code.to_lowercase()))
            .await?);
    }
    let (sealed, enabled, _) = state.store.totp(user.id).await?;
    let (Some(sealed), true) = (sealed, enabled) else {
        return Ok(false);
    };
    let secret = state
        .secrets
        .open(&sealed, &format!("totp:{}", user.id))
        .map_err(ApiError::internal)?;
    match totp::verify(&secret, code, now_millis() / 1000) {
        Some(step) => Ok(state.store.use_totp_step(user.id, step).await?),
        None => Ok(false),
    }
}

pub async fn login_second_factor(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<SecondFactorInput>,
) -> ApiResult<Response> {
    let invalid = || ApiError::new(StatusCode::UNAUTHORIZED, "that code is not valid");
    let hash = hash_token(&input.ticket);
    let user_id = match state.store.challenge_attempt(hash.clone()).await {
        Ok(id) => id,
        Err(StoreError::NotFound) => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "this sign-in has expired; start again",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let user = state.store.user_by_id(user_id).await?;
    let ip = super::audit::client_ip(&headers);
    if user.disabled || !check_second_factor(&state, &user, &input.code).await? {
        super::audit::record_login(&state, &user, "auth.two_factor.failed", &ip, "totp").await;
        return Err(invalid());
    }
    state.store.delete_login_challenge(hash).await?;
    super::audit::record_login(&state, &user, "auth.login", &ip, "password+totp").await;
    begin_session(&state, &user, StatusCode::OK).await
}

// ---------------------------------------------------------------------------------------------
// Two-factor authentication

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorStatus {
    enabled: bool,
    recovery_codes_left: i64,
    /// The organization or a project requires it.
    required: bool,
}

pub async fn two_factor_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<TwoFactorStatus>> {
    let u = require_user(&user)?;
    Ok(Json(TwoFactorStatus {
        enabled: u.two_factor,
        recovery_codes_left: state.store.recovery_codes_left(u.id).await?,
        required: state.settings.get().await.require_two_factor,
    }))
}

/// Starts enrolling: a new secret, as text and as a QR code to scan.
pub async fn two_factor_setup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Value>> {
    let u = require_user(&user)?;
    if u.two_factor {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor authentication is already on",
        ));
    }
    let secret = totp::new_secret();
    let sealed = state.secrets.seal(&secret, &format!("totp:{}", u.id));
    state.store.begin_totp(u.id, sealed).await?;
    let issuer = "Bytewharf";
    let uri = totp::otpauth_uri(issuer, &u.username, &secret);
    Ok(Json(json!({
        "secret": totp::base32(&secret),
        "uri": uri,
        "qrSvg": totp::qr_svg(&uri),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeInput {
    code: String,
}

/// Turns two-factor authentication on once a code from the new secret checks out, and returns
/// the recovery codes (shown once).
pub async fn two_factor_enable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<CodeInput>,
) -> ApiResult<Json<Value>> {
    let u = require_user(&user)?;
    let (sealed, enabled, _) = state.store.totp(u.id).await?;
    if enabled {
        return Err(ApiError::new(StatusCode::CONFLICT, "already on"));
    }
    let sealed = sealed.ok_or_else(|| ApiError::bad_request("start the setup first"))?;
    let secret = state
        .secrets
        .open(&sealed, &format!("totp:{}", u.id))
        .map_err(ApiError::internal)?;
    let Some(step) = totp::verify(&secret, &input.code, now_millis() / 1000) else {
        return Err(ApiError::bad_request(
            "that code does not match; check your device's clock",
        ));
    };
    let codes = totp::recovery_codes();
    state
        .store
        .enable_totp(u.id, codes.iter().map(|c| hash_token(c)).collect())
        .await?;
    state.store.use_totp_step(u.id, step).await?;
    Ok(Json(json!({ "recoveryCodes": codes })))
}

/// Turns two-factor authentication off; needs a current code (or a recovery code).
pub async fn two_factor_disable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<CodeInput>,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    if !u.two_factor {
        return Err(ApiError::bad_request("two-factor authentication is off"));
    }
    if state.settings.get().await.require_two_factor {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "your organization requires two-factor authentication",
        ));
    }
    if !check_second_factor(&state, u, &input.code).await? {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "that code is not valid",
        ));
    }
    state.store.disable_totp(u.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces the recovery codes; needs a current code.
pub async fn two_factor_recovery_codes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<CodeInput>,
) -> ApiResult<Json<Value>> {
    let u = require_user(&user)?;
    if !u.two_factor || !check_second_factor(&state, u, &input.code).await? {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "that code is not valid",
        ));
    }
    let codes = totp::recovery_codes();
    state
        .store
        .enable_totp(u.id, codes.iter().map(|c| hash_token(c)).collect())
        .await?;
    Ok(Json(json!({ "recoveryCodes": codes })))
}

// ---------------------------------------------------------------------------------------------
// The signed-in account: password, sessions, linked identities, access

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PasswordInput {
    current_password: String,
    new_password: String,
}

pub fn check_new_password(p: &str) -> ApiResult<()> {
    if char_len(p) < MIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if p.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be at most {MAX_PASSWORD_LEN} bytes"
        )));
    }
    Ok(())
}

/// Changes the password and ends every other session.
pub async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<PasswordInput>,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    if !auth::check_password(u.password_hash.clone(), input.current_password).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "your current password is not right",
        ));
    }
    check_new_password(&input.new_password)?;
    let hash = hash_password(input.new_password).await?;
    state.store.set_password_hash(u.id, hash).await?;
    let keep = auth::session_cookie(&headers).map(|t| hash_token(&t));
    state.store.end_other_sessions(u.id, keep).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<SessionInfo>>> {
    let u = require_user(&user)?;
    let current = auth::session_cookie(&headers).map(|t| hash_token(&t)[..16].to_string());
    let mut sessions = state.store.list_sessions(u.id).await?;
    for s in &mut sessions {
        s.current = current.as_deref() == Some(s.id.as_str());
    }
    Ok(Json(sessions))
}

pub async fn end_session(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    state.store.end_session(u.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn end_other_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    let keep = auth::session_cookie(&headers).map(|t| hash_token(&t));
    state.store.end_other_sessions(u.id, keep).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_identities(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<LinkedIdentity>>> {
    let u = require_user(&user)?;
    Ok(Json(state.store.user_identities(u.id).await?))
}

pub async fn unlink_identity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(provider): Path<String>,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    if u.source != "local" && u.source == provider {
        return Err(ApiError::bad_request(
            "this account signs in only through that provider",
        ));
    }
    state.store.unlink_identity(u.id, provider).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MyAccess {
    /// Organization permissions.
    org_permissions: Perms,
    groups: Vec<Group>,
    bindings: Vec<Binding>,
}

/// What the signed-in user may do, and why.
pub async fn my_access(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<MyAccess>> {
    let u = require_user(&user)?;
    Ok(Json(MyAccess {
        org_permissions: state.auth.org_perms(u).await?,
        groups: state.store.user_groups(u.id).await?,
        bindings: state.store.user_bindings(u.id).await?,
    }))
}

// ---------------------------------------------------------------------------------------------
// Accounts (administration)

#[derive(Deserialize)]
pub struct UserQuery {
    q: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSummary {
    id: i64,
    username: String,
}

/// Usernames matching a search, for choosing people to give roles to.
pub async fn search_users(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<UserQuery>,
) -> ApiResult<Json<Vec<UserSummary>>> {
    require_user(&user)?;
    let q = q.q.unwrap_or_default().to_lowercase();
    Ok(Json(
        state
            .store
            .list_users()
            .await?
            .into_iter()
            .filter(|u| !u.disabled && u.username.contains(&q))
            .take(20)
            .map(|u| UserSummary {
                id: u.id,
                username: u.username,
            })
            .collect(),
    ))
}

pub async fn admin_list_users(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<User>>> {
    require_org(&state, &user, Perm::OrgUsersManage).await?;
    Ok(Json(state.store.list_users().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUserInput {
    username: String,
    email: String,
    password: String,
}

/// Creates an account, for organizations where sign-up is closed.
pub async fn admin_create_user(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<NewUserInput>,
) -> ApiResult<(StatusCode, Json<User>)> {
    require_org(&state, &user, Perm::OrgUsersManage).await?;
    let username = input.username.trim().to_lowercase();
    if !valid_slug(&username) {
        return Err(ApiError::bad_request(
            "username must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    if !super::api::valid_email(input.email.trim()) {
        return Err(ApiError::bad_request("enter a valid email address"));
    }
    check_new_password(&input.password)?;
    let hash = hash_password(input.password).await?;
    let u = state
        .store
        .create_user(username, input.email.trim().to_string(), hash)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "that username or email is already taken",
            ),
            other => other.into(),
        })?;
    Ok((StatusCode::CREATED, Json(u)))
}

async fn user_named(state: &AppState, username: &str) -> ApiResult<User> {
    state
        .store
        .user_by_username(username.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "user not found"),
            other => other.into(),
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UserUpdate {
    is_admin: Option<bool>,
    disabled: Option<bool>,
}

pub async fn admin_update_user(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(username): Path<String>,
    JsonBody(input): JsonBody<UserUpdate>,
) -> ApiResult<Json<User>> {
    let me = require_org(&state, &user, Perm::OrgUsersManage).await?;
    // Making or unmaking site admins is for site admins only.
    if input.is_admin.is_some() && !me.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can change who is a site admin",
        ));
    }
    let target = user_named(&state, &username).await?;
    if target.is_admin && !me.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can change a site admin's account",
        ));
    }
    let updated = state
        .store
        .update_user(target.id, input.is_admin, input.disabled)
        .await
        .map_err(|e| match e {
            StoreError::LastAdmin => ApiError::new(
                StatusCode::CONFLICT,
                "the site needs at least one enabled site admin",
            ),
            other => other.into(),
        })?;
    Ok(Json(updated))
}

/// Turns off someone's two-factor authentication, for when they have lost their device and
/// their recovery codes.
pub async fn admin_reset_two_factor(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(username): Path<String>,
) -> ApiResult<StatusCode> {
    let me = require_org(&state, &user, Perm::OrgUsersManage).await?;
    let target = user_named(&state, &username).await?;
    if target.is_admin && !me.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can change a site admin's account",
        ));
    }
    state.store.disable_totp(target.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_user_access(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(username): Path<String>,
) -> ApiResult<Json<Value>> {
    require_org(&state, &user, Perm::OrgUsersManage).await?;
    let target = user_named(&state, &username).await?;
    Ok(Json(json!({
        "orgPermissions": state.auth.org_perms(&target).await?,
        "groups": state.store.user_groups(target.id).await?,
        "bindings": state.store.user_bindings(target.id).await?,
        "identities": state.store.user_identities(target.id).await?,
    })))
}

// ---------------------------------------------------------------------------------------------
// Roles

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionInfo {
    key: &'static str,
    description: &'static str,
    /// Applies to the organization rather than to projects.
    org: bool,
}

pub async fn permission_catalog() -> Json<Vec<PermissionInfo>> {
    Json(
        Perm::ALL
            .iter()
            .map(|p| PermissionInfo {
                key: p.key(),
                description: p.description(),
                org: p.is_org(),
            })
            .collect(),
    )
}

/// Every role: anyone signed in may see them, to understand and assign access.
pub async fn list_roles(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<RoleDef>>> {
    require_user(&user)?;
    Ok(Json(state.store.list_roles().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleInput {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
}

fn check_role(input: &RoleInput) -> ApiResult<Perms> {
    let name = input.name.trim();
    if !valid_slug(name) {
        return Err(ApiError::bad_request(
            "role names are 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    if char_len(&input.description) > 300 {
        return Err(ApiError::bad_request("description is too long"));
    }
    let perms = Perms::parse(&input.permissions).map_err(ApiError::bad_request)?;
    if perms.is_empty() {
        return Err(ApiError::bad_request(
            "a role needs at least one permission",
        ));
    }
    // Every project permission is useless without seeing the project.
    if !perms.project_only().is_empty() && !perms.has(Perm::Read) {
        return Err(ApiError::bad_request(
            "roles with project permissions must include \"read\"",
        ));
    }
    Ok(perms)
}

fn role_conflict(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(StatusCode::CONFLICT, "a role with that name exists"),
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "no such custom role"),
        other => other.into(),
    }
}

/// Refuses, for anyone but a site admin, a change that would hand out permissions the caller
/// does not hold across the organization: managing roles or groups must not be a way to give
/// yourself more access.
async fn require_holds(state: &AppState, me: &User, perms: Perms, what: &str) -> ApiResult<()> {
    if me.is_admin || state.auth.org_perms(me).await?.contains(perms) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        format!("you can only {what} whose permissions you hold across the organization"),
    ))
}

pub async fn create_role(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<RoleInput>,
) -> ApiResult<(StatusCode, Json<RoleDef>)> {
    let me = require_org(&state, &user, Perm::OrgAccessManage).await?;
    let perms = check_role(&input)?;
    require_holds(&state, &me, perms, "create roles").await?;
    let role = state
        .store
        .save_role(
            None,
            input.name.trim().to_string(),
            input.description,
            perms,
        )
        .await
        .map_err(role_conflict)?;
    Ok((StatusCode::CREATED, Json(role)))
}

pub async fn update_role(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<RoleInput>,
) -> ApiResult<Json<RoleDef>> {
    let me = require_org(&state, &user, Perm::OrgAccessManage).await?;
    let perms = check_role(&input)?;
    require_holds(&state, &me, perms, "give roles permissions").await?;
    Ok(Json(
        state
            .store
            .save_role(
                Some(id),
                input.name.trim().to_string(),
                input.description,
                perms,
            )
            .await
            .map_err(role_conflict)?,
    ))
}

pub async fn delete_role(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    state.store.delete_role(id).await.map_err(|e| match e {
        StoreError::LastAdmin => ApiError::new(
            StatusCode::CONFLICT,
            "some project would be left without anyone able to manage it",
        ),
        other => role_conflict(other),
    })?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// User groups

/// Every group: anyone signed in may see them, to give them roles.
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<Group>>> {
    require_user(&user)?;
    Ok(Json(state.store.list_groups().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupInput {
    name: String,
    #[serde(default)]
    description: String,
    /// Slug of a sign-in provider whose group claims this group follows.
    #[serde(default)]
    provider: Option<String>,
}

async fn check_group(state: &AppState, input: &GroupInput) -> ApiResult<Option<i64>> {
    let name = input.name.trim();
    if name.is_empty() || char_len(name) > 100 || name.contains(['/', '\n']) {
        return Err(ApiError::bad_request(
            "group names are 1-100 characters, without '/'",
        ));
    }
    if char_len(&input.description) > 300 {
        return Err(ApiError::bad_request("description is too long"));
    }
    match input.provider.as_deref().filter(|p| !p.is_empty()) {
        None => Ok(None),
        Some(slug) => Ok(Some(
            state
                .store
                .provider_by_slug(slug.to_string())
                .await
                .map_err(|_| ApiError::bad_request(format!("no sign-in provider {slug:?}")))?
                .id,
        )),
    }
}

fn group_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "a group with that name exists")
        }
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "group not found"),
        StoreError::LastAdmin => ApiError::new(
            StatusCode::CONFLICT,
            "some project would be left without anyone able to manage it",
        ),
        other => other.into(),
    }
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<GroupInput>,
) -> ApiResult<(StatusCode, Json<Group>)> {
    require_org(&state, &user, Perm::OrgGroupsManage).await?;
    let provider = check_group(&state, &input).await?;
    let g = state
        .store
        .save_group(
            None,
            input.name.trim().to_string(),
            input.description,
            provider,
        )
        .await
        .map_err(group_error)?;
    Ok((StatusCode::CREATED, Json(g)))
}

pub async fn update_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<GroupInput>,
) -> ApiResult<Json<Group>> {
    let me = require_org(&state, &user, Perm::OrgGroupsManage).await?;
    let provider = check_group(&state, &input).await?;
    // Pointing a group at an identity provider changes who its members are.
    let granted = state.store.group_binding_perms(id).await?;
    require_holds(&state, &me, granted, "change groups").await?;
    Ok(Json(
        state
            .store
            .save_group(
                Some(id),
                input.name.trim().to_string(),
                input.description,
                provider,
            )
            .await
            .map_err(group_error)?,
    ))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgGroupsManage).await?;
    state.store.delete_group(id).await.map_err(group_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn group_members(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<GroupMember>>> {
    require_user(&user)?;
    state.store.group(id).await.map_err(group_error)?;
    Ok(Json(state.store.group_members(id).await?))
}

pub async fn add_group_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((id, username)): Path<(i64, String)>,
) -> ApiResult<StatusCode> {
    let me = require_org(&state, &user, Perm::OrgGroupsManage).await?;
    state.store.group(id).await.map_err(group_error)?;
    let granted = state.store.group_binding_perms(id).await?;
    require_holds(&state, &me, granted, "add members to groups").await?;
    let target = user_named(&state, &username).await?;
    state.store.add_group_member(id, target.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_group_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((id, username)): Path<(i64, String)>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgGroupsManage).await?;
    let target = user_named(&state, &username).await?;
    state
        .store
        .remove_group_member(id, target.id)
        .await
        .map_err(group_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Resource groups

pub async fn list_resource_groups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ResourceGroup>>> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    Ok(Json(state.store.list_resource_groups().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGroupInput {
    name: String,
    #[serde(default)]
    description: String,
    /// Project slugs.
    #[serde(default)]
    projects: Vec<String>,
}

async fn resource_group_input(state: &AppState, input: &ResourceGroupInput) -> ApiResult<Vec<i64>> {
    let name = input.name.trim();
    if name.is_empty() || char_len(name) > 100 {
        return Err(ApiError::bad_request("names are 1-100 characters"));
    }
    let mut ids = Vec::new();
    for slug in &input.projects {
        ids.push(
            state
                .store
                .project_by_slug(slug.clone())
                .await
                .map_err(|_| ApiError::bad_request(format!("no project {slug:?}")))?
                .id,
        );
    }
    Ok(ids)
}

fn rg_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "a resource group with that name exists",
        ),
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "resource group not found"),
        other => other.into(),
    }
}

pub async fn create_resource_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ResourceGroupInput>,
) -> ApiResult<(StatusCode, Json<ResourceGroup>)> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    let ids = resource_group_input(&state, &input).await?;
    let g = state
        .store
        .save_resource_group(None, input.name.trim().to_string(), input.description, ids)
        .await
        .map_err(rg_error)?;
    Ok((StatusCode::CREATED, Json(g)))
}

pub async fn update_resource_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<ResourceGroupInput>,
) -> ApiResult<Json<ResourceGroup>> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    let ids = resource_group_input(&state, &input).await?;
    Ok(Json(
        state
            .store
            .save_resource_group(
                Some(id),
                input.name.trim().to_string(),
                input.description,
                ids,
            )
            .await
            .map_err(rg_error)?,
    ))
}

pub async fn delete_resource_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    state
        .store
        .delete_resource_group(id)
        .await
        .map_err(rg_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Role bindings at each scope

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingInput {
    /// A username, or...
    #[serde(default)]
    user: Option<String>,
    /// ...a group name.
    #[serde(default)]
    group: Option<String>,
    /// A role name.
    role: String,
}

async fn subject_of(state: &AppState, input: &BindingInput) -> ApiResult<Subject> {
    match (&input.user, &input.group) {
        (Some(u), None) => Ok(Subject::User(user_named(state, u).await?.id)),
        (None, Some(g)) => Ok(Subject::Group(
            state
                .store
                .group_by_name(g.clone())
                .await
                .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "group not found"))?
                .id,
        )),
        _ => Err(ApiError::bad_request("give either a user or a group")),
    }
}

async fn bind(
    state: &AppState,
    scope: Scope,
    scope_id: i64,
    input: BindingInput,
) -> ApiResult<(StatusCode, Json<Binding>)> {
    let subject = subject_of(state, &input).await?;
    let role = state
        .store
        .role_by_name(input.role.clone())
        .await
        .map_err(|_| ApiError::bad_request(format!("no role {:?}", input.role)))?;
    let b = state
        .store
        .set_binding(scope, scope_id, subject, role.id)
        .await
        .map_err(binding_error)?;
    Ok((StatusCode::CREATED, Json(b)))
}

fn binding_error(e: StoreError) -> ApiError {
    match e {
        StoreError::LastAdmin => ApiError::new(
            StatusCode::CONFLICT,
            "a project needs someone able to manage it",
        ),
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "binding not found"),
        other => other.into(),
    }
}

pub async fn org_bindings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<Binding>>> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    Ok(Json(state.store.list_bindings(Scope::Org, Some(0)).await?))
}

pub async fn add_org_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<BindingInput>,
) -> ApiResult<(StatusCode, Json<Binding>)> {
    let me = require_org(&state, &user, Perm::OrgAccessManage).await?;
    // Organization roles can carry organization permissions; only a site admin may give
    // permissions they do not hold themselves.
    let role = state
        .store
        .role_by_name(input.role.clone())
        .await
        .map_err(|_| ApiError::bad_request(format!("no role {:?}", input.role)))?;
    if !me.is_admin && !state.auth.org_perms(&me).await?.contains(role.permissions) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you can only give organization roles whose permissions you hold",
        ));
    }
    bind(&state, Scope::Org, 0, input).await
}

pub async fn remove_org_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    state
        .store
        .remove_binding(Scope::Org, Some(0), id)
        .await
        .map_err(binding_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn resource_group_bindings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Binding>>> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    Ok(Json(
        state
            .store
            .list_bindings(Scope::ResourceGroup, Some(id))
            .await?,
    ))
}

pub async fn add_resource_group_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<BindingInput>,
) -> ApiResult<(StatusCode, Json<Binding>)> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    state.store.resource_group(id).await.map_err(rg_error)?;
    bind(&state, Scope::ResourceGroup, id, input).await
}

pub async fn remove_resource_group_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((id, binding)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgAccessManage).await?;
    state
        .store
        .remove_binding(Scope::ResourceGroup, Some(id), binding)
        .await
        .map_err(binding_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectAccessView {
    /// Bindings on the project itself.
    bindings: Vec<Binding>,
    /// Bindings that reach the project from the organization or a resource group.
    inherited: Vec<Binding>,
}

pub async fn project_bindings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<ProjectAccessView>> {
    let (project, _) = load_project(&state, &user, &slug, Perm::Read).await?;
    let mut inherited = state.store.list_bindings(Scope::Org, Some(0)).await?;
    for rg in state.store.list_resource_groups().await? {
        if rg.projects.contains(&project.slug) {
            inherited.extend(
                state
                    .store
                    .list_bindings(Scope::ResourceGroup, Some(rg.id))
                    .await?,
            );
        }
    }
    Ok(Json(ProjectAccessView {
        bindings: state
            .store
            .list_bindings(Scope::Project, Some(project.id))
            .await?,
        inherited,
    }))
}

pub async fn add_project_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    JsonBody(input): JsonBody<BindingInput>,
) -> ApiResult<(StatusCode, Json<Binding>)> {
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
    bind(&state, Scope::Project, project.id, input).await
}

pub async fn remove_project_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
    state
        .store
        .remove_binding(Scope::Project, Some(project.id), id)
        .await
        .map_err(binding_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn repo_bindings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<Vec<Binding>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_bindings(Scope::Repo, Some(repo.id))
            .await?,
    ))
}

/// Repository roles are managed by those who manage the project.
async fn repo_for_managers(
    state: &AppState,
    user: &CurrentUser,
    project: &str,
    repo: &str,
) -> ApiResult<crate::store::Repo> {
    let (project, _) = load_project(state, user, project, Perm::ProjectManage).await?;
    state
        .store
        .repo_by_slug(project.id, repo.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "repository not found"),
            other => other.into(),
        })
}

pub async fn add_repo_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    JsonBody(input): JsonBody<BindingInput>,
) -> ApiResult<(StatusCode, Json<Binding>)> {
    let repo = repo_for_managers(&state, &user, &project, &repo).await?;
    bind(&state, Scope::Repo, repo.id, input).await
}

pub async fn remove_repo_binding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let repo = repo_for_managers(&state, &user, &project, &repo).await?;
    state
        .store
        .remove_binding(Scope::Repo, Some(repo.id), id)
        .await
        .map_err(binding_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists providers for the sign-in page; also used by the settings page.
pub fn provider_summary(p: &Provider) -> Value {
    json!({ "slug": p.slug, "name": p.name, "kind": p.kind })
}
