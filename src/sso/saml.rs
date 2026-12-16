//! SAML 2.0 Web Browser SSO, as a service provider: requests go to the identity provider by
//! HTTP-POST, and signed responses come back to the assertion consumer service by HTTP-POST.
//!
//! Only sign-ins this server started are accepted (`InResponseTo` must name a pending
//! request), and the assertion read is exactly the element whose signature was checked.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use super::xml::{self, Element, XmlError, escape};
use super::{AccountRules, ExternalIdentity};

pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// Allowed clock difference with the identity provider.
const SKEW_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SamlConfig {
    /// Where to send people to sign in (the HTTP-POST binding).
    pub idp_sso_url: String,
    pub idp_entity_id: String,
    /// The identity provider's signing certificate, PEM.
    pub idp_certificate: String,
    /// This server's entity id; defaults to its metadata URL.
    pub sp_entity_id: String,
    /// Attributes to read; an empty name for the username or email uses the NameID.
    pub username_attribute: String,
    pub email_attribute: String,
    pub groups_attribute: String,
    #[serde(flatten)]
    pub rules: AccountRules,
}

impl Default for SamlConfig {
    fn default() -> Self {
        Self {
            idp_sso_url: String::new(),
            idp_entity_id: String::new(),
            idp_certificate: String::new(),
            sp_entity_id: String::new(),
            username_attribute: "username".into(),
            email_attribute: "email".into(),
            groups_attribute: "groups".into(),
            rules: AccountRules::default(),
        }
    }
}

impl SamlConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.idp_sso_url.starts_with("https://") || self.idp_sso_url.starts_with("http://")) {
            return Err("set the identity provider's sign-in URL".into());
        }
        if self.idp_entity_id.is_empty() {
            return Err("set the identity provider's entity id".into());
        }
        xml::public_key_from_pem(&self.idp_certificate)
            .map(|_| ())
            .map_err(|e| format!("identity provider certificate: {e}"))
    }
}

/// Where this server's SAML endpoints are.
pub struct ServiceProvider {
    pub entity_id: String,
    pub acs_url: String,
}

/// An AuthnRequest, ready for the HTTP-POST binding (base64 of the XML).
pub fn authn_request(cfg: &SamlConfig, sp: &ServiceProvider, id: &str, now_secs: i64) -> String {
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>"#,
        escape(id),
        format_time(now_secs),
        escape(&cfg.idp_sso_url),
        escape(&sp.acs_url),
        escape(&sp.entity_id),
    );
    STANDARD.encode(xml)
}

/// The HTML page that posts a request to the identity provider.
pub fn post_form(url: &str, field: &str, value: &str, relay_state: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Signing in…</title></head><body><form method="post" action="{}"><input type="hidden" name="{}" value="{}"><input type="hidden" name="RelayState" value="{}"><noscript><button type="submit">Continue</button></noscript></form><script>document.forms[0].submit()</script></body></html>"#,
        escape(url),
        escape(field),
        escape(value),
        escape(relay_state)
    )
}

/// Service provider metadata for the identity provider's administrator.
pub fn metadata(sp: &ServiceProvider) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{PROTOCOL_NS}">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
        escape(&sp.entity_id),
        escape(&sp.acs_url)
    )
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SamlError(pub String);

impl From<XmlError> for SamlError {
    fn from(e: XmlError) -> Self {
        SamlError(e.0)
    }
}

fn fail(s: impl Into<String>) -> SamlError {
    SamlError(s.into())
}

/// The request id a response answers, read before anything is checked, to find the pending
/// sign-in it belongs to.
pub fn in_response_to(saml_response_b64: &str) -> Result<String, SamlError> {
    let doc = decode(saml_response_b64)?;
    doc.attr("InResponseTo")
        .map(str::to_string)
        .ok_or_else(|| fail("the response does not answer a sign-in request from this server"))
}

fn decode(b64: &str) -> Result<Element, SamlError> {
    let bytes = STANDARD
        .decode(b64.split_whitespace().collect::<String>())
        .map_err(|_| fail("the SAML response is not base64"))?;
    if bytes.len() > 512 * 1024 {
        return Err(fail("the SAML response is too large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| fail("the SAML response is not UTF-8"))?;
    Ok(xml::parse(&text)?)
}

/// Checks a SAML response for the request `request_id` and returns who signed in.
pub fn consume(
    cfg: &SamlConfig,
    sp: &ServiceProvider,
    saml_response_b64: &str,
    request_id: &str,
    now_secs: i64,
) -> Result<ExternalIdentity, SamlError> {
    let key = xml::public_key_from_pem(&cfg.idp_certificate)?;
    let response = decode(saml_response_b64)?;
    if !response.is(PROTOCOL_NS, "Response") {
        return Err(fail("not a SAML response"));
    }
    xml::check_unique_ids(&response)?;
    if response.attr("InResponseTo") != Some(request_id) {
        return Err(fail("the response is for a different sign-in"));
    }
    if let Some(dest) = response.attr("Destination")
        && dest != sp.acs_url
    {
        return Err(fail("the response was sent to a different address"));
    }
    if let Some(issuer) = response.child(ASSERTION_NS, "Issuer")
        && issuer.text().trim() != cfg.idp_entity_id
    {
        return Err(fail("the response is from a different identity provider"));
    }
    let status = response
        .child(PROTOCOL_NS, "Status")
        .and_then(|s| s.child(PROTOCOL_NS, "StatusCode"))
        .and_then(|c| c.attr("Value"));
    if status != Some(SUCCESS) {
        return Err(fail(format!(
            "the identity provider did not sign you in ({})",
            status.unwrap_or("no status")
        )));
    }
    if response.child(ASSERTION_NS, "EncryptedAssertion").is_some() {
        return Err(fail(
            "encrypted assertions are not supported; turn assertion encryption off for this service provider",
        ));
    }
    let mut assertions = response.children_named(ASSERTION_NS, "Assertion");
    let assertion = assertions
        .next()
        .ok_or_else(|| fail("the response has no assertion"))?;
    if assertions.next().is_some() {
        return Err(fail("the response has more than one assertion"));
    }

    // Either the response (which then covers its assertion) or the assertion must be signed.
    let response_signed = response.child(xml::DSIG_NS, "Signature").is_some();
    if response_signed {
        xml::verify_enveloped(&response, &key)?;
    }
    if assertion.child(xml::DSIG_NS, "Signature").is_some() {
        xml::verify_enveloped(assertion, &key)?;
    } else if !response_signed {
        return Err(fail("neither the response nor its assertion is signed"));
    }

    if assertion
        .child(ASSERTION_NS, "Issuer")
        .map(|i| i.text().trim().to_string())
        .as_deref()
        != Some(cfg.idp_entity_id.as_str())
    {
        return Err(fail("the assertion is from a different identity provider"));
    }
    let subject = assertion
        .child(ASSERTION_NS, "Subject")
        .ok_or_else(|| fail("the assertion has no subject"))?;
    let name_id = subject
        .child(ASSERTION_NS, "NameID")
        .map(|n| n.text().trim().to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| fail("the assertion has no NameID"))?;
    let confirmed = subject
        .children_named(ASSERTION_NS, "SubjectConfirmation")
        .filter(|c| c.attr("Method") == Some(BEARER))
        .filter_map(|c| c.child(ASSERTION_NS, "SubjectConfirmationData"))
        .any(|d| {
            d.attr("Recipient") == Some(sp.acs_url.as_str())
                && d.attr("InResponseTo").is_none_or(|r| r == request_id)
                && d.attr("NotOnOrAfter")
                    .and_then(parse_time)
                    .is_some_and(|t| now_secs < t + SKEW_SECS)
                && d.attr("NotBefore")
                    .and_then(parse_time)
                    .is_none_or(|t| now_secs + SKEW_SECS >= t)
        });
    if !confirmed {
        return Err(fail(
            "the assertion is not confirmed for this server, or has expired",
        ));
    }
    if let Some(cond) = assertion.child(ASSERTION_NS, "Conditions") {
        if let Some(t) = cond.attr("NotBefore").and_then(parse_time)
            && now_secs + SKEW_SECS < t
        {
            return Err(fail("the assertion is not valid yet"));
        }
        if let Some(t) = cond.attr("NotOnOrAfter").and_then(parse_time)
            && now_secs >= t + SKEW_SECS
        {
            return Err(fail("the assertion has expired"));
        }
        for restriction in cond.children_named(ASSERTION_NS, "AudienceRestriction") {
            if !restriction
                .children_named(ASSERTION_NS, "Audience")
                .any(|a| a.text().trim() == sp.entity_id)
            {
                return Err(fail("the assertion is for a different service provider"));
            }
        }
    }

    let attribute = |name: &str| -> Vec<String> {
        if name.is_empty() {
            return Vec::new();
        }
        assertion
            .children_named(ASSERTION_NS, "AttributeStatement")
            .flat_map(|s| s.children_named(ASSERTION_NS, "Attribute"))
            .filter(|a| a.attr("Name") == Some(name) || a.attr("FriendlyName") == Some(name))
            .flat_map(|a| a.children_named(ASSERTION_NS, "AttributeValue"))
            .map(|v| v.text().trim().to_string())
            .filter(|v| !v.is_empty())
            .collect()
    };
    let email = attribute(&cfg.email_attribute)
        .into_iter()
        .next()
        .or_else(|| name_id.contains('@').then(|| name_id.clone()));
    Ok(ExternalIdentity {
        username: attribute(&cfg.username_attribute).into_iter().next(),
        email,
        groups: attribute(&cfg.groups_attribute),
        subject: name_id,
    })
}

// ---------------------------------------------------------------------------------------------
// xs:dateTime in UTC

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if m <= 2 {
            yoe + era * 400 + 1
        } else {
            yoe + era * 400
        },
        m,
        d,
    )
}

/// `YYYY-MM-DDThh:mm:ss[.fff](Z|±hh:mm)` to Unix seconds.
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-');
    let (y, mo, da): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let (clock, offset) = if let Some(c) = time.strip_suffix('Z') {
        (c, 0)
    } else if let Some(i) = time.rfind(['+', '-']) {
        let (c, off) = time.split_at(i);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let (h, m) = off[1..].split_once(':')?;
        (
            c,
            sign * (h.parse::<i64>().ok()? * 3600 + m.parse::<i64>().ok()? * 60),
        )
    } else {
        (time, 0)
    };
    let clock = clock.split('.').next()?;
    let mut c = clock.splitn(3, ':');
    let (h, mi, se): (i64, i64, i64) = (
        c.next()?.parse().ok()?,
        c.next()?.parse().ok()?,
        c.next()?.parse().ok()?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, da) * 86400 + h * 3600 + mi * 60 + se - offset)
}

pub fn format_time(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86400));
    let t = secs.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        t % 3600 / 60,
        t % 60
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rsa::RsaPrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::{EncodePublicKey, LineEnding};
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::{Digest, Sha256};

    /// Signs the element with `id` inside `doc` the way identity providers do: an enveloped
    /// signature inserted after its Issuer.
    pub(crate) fn sign(doc: &str, id: &str, key: &RsaPrivateKey) -> String {
        let root = xml::parse(doc).unwrap();
        let target = root
            .descendants()
            .into_iter()
            .find(|e| e.attr("ID") == Some(id))
            .unwrap()
            .clone();
        let digest = STANDARD.encode(Sha256::digest(xml::exc_c14n(&target, None, &[]).as_bytes()));
        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="{ds}"><ds:CanonicalizationMethod Algorithm="{c}"/><ds:SignatureMethod Algorithm="{m}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="{env}"/><ds:Transform Algorithm="{c}"/></ds:Transforms><ds:DigestMethod Algorithm="{d}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
            ds = xml::DSIG_NS,
            c = xml::EXC_C14N,
            m = xml::RSA_SHA256,
            env = xml::ENVELOPED,
            d = xml::SHA256,
        );
        let canonical = xml::exc_c14n(&xml::parse(&signed_info).unwrap(), None, &[]);
        let sig = SigningKey::<Sha256>::new(key.clone()).sign(canonical.as_bytes());
        let signature = format!(
            r#"<ds:Signature xmlns:ds="{}">{}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
            xml::DSIG_NS,
            signed_info.replacen(&format!(r#" xmlns:ds="{}""#, xml::DSIG_NS), "", 1),
            STANDARD.encode(sig.to_bytes())
        );
        // Insert after the target's Issuer element.
        let start = doc.find(&format!(r#"ID="{id}""#)).unwrap();
        let issuer_end =
            doc[start..].find("</saml:Issuer>").unwrap() + start + "</saml:Issuer>".len();
        format!("{}{}{}", &doc[..issuer_end], signature, &doc[issuer_end..])
    }

    pub(crate) fn response(now: i64, acs: &str, sp: &str, req: &str, name: &str) -> String {
        let later = format_time(now + 300);
        let before = format_time(now - 60);
        let at = format_time(now);
        format!(
            r#"<samlp:Response xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="_r1" Version="2.0" IssueInstant="{at}" Destination="{acs}" InResponseTo="{req}"><saml:Issuer>https://idp.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="{at}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>{name}</saml:NameID><saml:SubjectConfirmation Method="{BEARER}"><saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{req}" NotOnOrAfter="{later}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{before}" NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="username"><saml:AttributeValue>sam</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>dev</saml:AttributeValue><saml:AttributeValue>ops</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        )
    }

    pub(crate) fn test_key() -> (RsaPrivateKey, String) {
        let key = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let pem = key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        (key, pem)
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-12-16T10:20:30.123Z"), Some(1797416430));
        assert_eq!(parse_time("2026-12-16T12:20:30+02:00"), Some(1797416430));
        assert_eq!(format_time(1797416430), "2026-12-16T10:20:30Z");
        assert_eq!(parse_time("nope"), None);
    }

    /// Responses signed by another XML Signature implementation, with a certificate.
    #[test]
    fn independently_signed_responses() {
        let cfg = SamlConfig {
            idp_sso_url: "https://idp.example/sso".into(),
            idp_entity_id: "https://idp.example".into(),
            idp_certificate: include_str!("../../tests/fixtures/saml/cert.pem").into(),
            ..Default::default()
        };
        let sp = ServiceProvider {
            entity_id: "https://bw.example/api/v1/sso/corp/metadata".into(),
            acs_url: "https://bw.example/api/v1/sso/corp/acs".into(),
        };
        let now = parse_time("2026-12-16T10:01:00Z").unwrap();
        for doc in [
            include_str!("../../tests/fixtures/saml/assertion-signed.xml"),
            include_str!("../../tests/fixtures/saml/response-signed.xml"),
        ] {
            let b64 = STANDARD.encode(doc);
            let id = consume(&cfg, &sp, &b64, "_req1", now).unwrap();
            assert_eq!(id.subject, "kim@corp.example");
            assert_eq!(id.username.as_deref(), Some("kim"));
            assert_eq!(id.groups, vec!["R&D <core>", "ops"]);
            let changed = STANDARD.encode(doc.replace(">ops<", ">admins<"));
            assert!(consume(&cfg, &sp, &changed, "_req1", now).is_err());
        }
    }

    #[test]
    fn signed_responses() {
        let (key, pem) = test_key();
        let (other, _) = test_key();
        let now = 1_800_000_000;
        let cfg = SamlConfig {
            idp_sso_url: "https://idp.example/sso".into(),
            idp_entity_id: "https://idp.example".into(),
            idp_certificate: pem,
            ..Default::default()
        };
        let sp = ServiceProvider {
            entity_id: "https://bw.example/sp".into(),
            acs_url: "https://bw.example/acs".into(),
        };
        let doc = response(now, &sp.acs_url, &sp.entity_id, "_req", "sam@corp.example");
        let ok = |d: &str, req: &str, at: i64| consume(&cfg, &sp, &STANDARD.encode(d), req, at);

        // Assertion signed.
        let signed = sign(&doc, "_a1", &key);
        let id = ok(&signed, "_req", now).unwrap();
        assert_eq!(id.subject, "sam@corp.example");
        assert_eq!(id.username.as_deref(), Some("sam"));
        assert_eq!(id.email.as_deref(), Some("sam@corp.example"));
        assert_eq!(id.groups, vec!["dev", "ops"]);
        assert_eq!(in_response_to(&STANDARD.encode(&signed)).unwrap(), "_req");

        // Response signed instead.
        assert!(ok(&sign(&doc, "_r1", &key), "_req", now).is_ok());
        // Unsigned, signed by someone else, for another request, expired.
        assert!(ok(&doc, "_req", now).is_err());
        assert!(ok(&sign(&doc, "_a1", &other), "_req", now).is_err());
        assert!(ok(&signed, "_other", now).is_err());
        assert!(ok(&signed, "_req", now + 3600).is_err());

        // Tampering with signed content.
        let tampered = signed.replace("sam@corp.example", "root@corp.example");
        assert!(
            ok(&tampered, "_req", now)
                .unwrap_err()
                .0
                .contains("changed")
        );
        // A comment inside the NameID does not change what is read.
        let commented = sign(&doc.replace("sam@corp", "sam@<!--x-->corp"), "_a1", &key);
        assert_eq!(
            ok(&commented, "_req", now).unwrap().subject,
            "sam@corp.example"
        );

        // Signature wrapping: a second, unsigned assertion next to the signed one.
        let evil = signed.replacen(
            "<saml:Assertion ID=\"_a1\"",
            &format!(
                "{}<saml:Assertion ID=\"_a1\"",
                doc[doc.find("<saml:Assertion").unwrap()..doc.find("</samlp:Response>").unwrap()]
                    .replace("_a1", "_evil")
                    .replace("sam@corp.example", "root@corp.example")
            ),
            1,
        );
        assert!(ok(&evil, "_req", now).is_err());
        // Or the same ID twice.
        let dup = signed.replacen("ID=\"_r1\"", "ID=\"_a1\"", 1);
        assert!(ok(&dup, "_req", now).is_err());
        // Audience for another service provider.
        let wrong_sp = sign(
            &doc.replace(&sp.entity_id, "https://other.example"),
            "_a1",
            &key,
        );
        assert!(ok(&wrong_sp, "_req", now).is_err());

        let req = String::from_utf8(
            STANDARD
                .decode(authn_request(&cfg, &sp, "_req", now))
                .unwrap(),
        )
        .unwrap();
        assert!(req.contains(r#"ID="_req""#) && req.contains(&sp.acs_url));
        assert!(xml::parse(&metadata(&sp)).is_ok());
    }
}
