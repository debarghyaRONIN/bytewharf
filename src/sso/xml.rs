//! Just enough XML for SAML: a small namespace-aware tree, Exclusive XML Canonicalization
//! (without comments), and XML Signature checking (enveloped RSA-SHA256 signatures).
//!
//! Documents with a DTD are refused outright, so there are no entities to expand or fetch.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use rsa::PublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use sha2::{Digest, Sha256};

pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct XmlError(pub String);

fn err(s: impl Into<String>) -> XmlError {
    XmlError(s.into())
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attr {
    pub prefix: String,
    pub local: String,
    /// The attribute's namespace; empty for unprefixed attributes.
    pub ns: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Element {
    pub prefix: String,
    pub local: String,
    pub ns: String,
    pub attrs: Vec<Attr>,
    /// Every namespace in scope here, `("", uri)` for the default one; later entries win.
    pub in_scope: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    pub fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.ns.is_empty() && a.local == local)
            .map(|a| a.value.as_str())
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn child(&self, ns: &str, local: &str) -> Option<&Element> {
        self.elements().find(|e| e.is(ns, local))
    }

    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.is(ns, local))
    }

    /// All the text inside, comments removed: what canonicalization (and so the signature)
    /// covers.
    pub fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            match n {
                Node::Text(t) => s.push_str(t),
                Node::Element(e) => s.push_str(&e.text()),
            }
        }
        s
    }

    fn ns_of(&self, prefix: &str) -> Option<&str> {
        self.in_scope
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str())
    }

    /// Every element at or below this one, in document order.
    pub fn descendants(&self) -> Vec<&Element> {
        let mut out = vec![self];
        for e in self.elements() {
            out.extend(e.descendants());
        }
        out
    }
}

/// Parses a document. Refuses DTDs and anything that is not one well-formed root element.
pub fn parse(input: &str) -> Result<Element, XmlError> {
    // XML processors turn every line ending into a line feed before anything else.
    let input = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut reader = Reader::from_str(&input);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;
    reader.config_mut().expand_empty_elements = true;

    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| err(format!("XML error: {e}")))?;
        match ev {
            Event::DocType(_) => return Err(err("XML documents with a DTD are not accepted")),
            Event::Start(start) => {
                if root.is_some() {
                    return Err(err("content after the root element"));
                }
                let parent_scope = stack
                    .last()
                    .map(|p| p.in_scope.clone())
                    .unwrap_or_else(|| vec![("xml".to_string(), XML_NS.to_string())]);
                stack.push(start_element(&start, parent_scope)?);
            }
            Event::End(_) => {
                let done = stack.pop().ok_or_else(|| err("unbalanced end tag"))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Node::Element(done)),
                    None => root = Some(done),
                }
            }
            Event::Text(t) => {
                let text = t.xml10_content().into_owned();
                push_text(&mut stack, &root, &text)?;
            }
            Event::GeneralRef(r) => {
                let name = r.into_inner();
                let text = resolve_reference(&name)?;
                push_text(&mut stack, &root, &text)?;
            }
            Event::CData(c) => {
                let text = c.xml10_content().into_owned();
                push_text(&mut stack, &root, &text)?;
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
            Event::Empty(_) => unreachable!("empty elements are expanded"),
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(err("unexpected end of document"));
    }
    root.ok_or_else(|| err("no root element"))
}

fn push_text(stack: &mut [Element], root: &Option<Element>, text: &str) -> Result<(), XmlError> {
    match stack.last_mut() {
        Some(e) => {
            if let Some(Node::Text(prev)) = e.children.last_mut() {
                prev.push_str(text);
            } else {
                e.children.push(Node::Text(text.to_string()));
            }
            Ok(())
        }
        None if text.trim().is_empty() => Ok(()),
        None if root.is_none() => Err(err("text before the root element")),
        None => Err(err("text after the root element")),
    }
}

fn resolve_reference(name: &str) -> Result<String, XmlError> {
    Ok(match name {
        "amp" => "&".into(),
        "lt" => "<".into(),
        "gt" => ">".into(),
        "quot" => "\"".into(),
        "apos" => "'".into(),
        n if n.starts_with("#x") => char_ref(u32::from_str_radix(&n[2..], 16).ok())?,
        n if n.starts_with('#') => char_ref(n[1..].parse().ok())?,
        _ => return Err(err(format!("undefined entity &{name};"))),
    })
}

fn char_ref(code: Option<u32>) -> Result<String, XmlError> {
    code.and_then(char::from_u32)
        .map(|c| c.to_string())
        .ok_or_else(|| err("invalid character reference"))
}

/// Unescapes an attribute value after normalizing its literal whitespace to spaces, as an XML
/// processor does.
fn attr_value(raw: &str) -> Result<String, XmlError> {
    let raw = raw.replace(['\t', '\n', '\r'], " ");
    let mut out = String::new();
    let mut rest = raw.as_str();
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let end = rest[i..]
            .find(';')
            .ok_or_else(|| err("unterminated reference in attribute"))?;
        out.push_str(&resolve_reference(&rest[i + 1..i + end])?);
        rest = &rest[i + end + 1..];
    }
    if rest.contains('<') {
        return Err(err("'<' in attribute value"));
    }
    out.push_str(rest);
    Ok(out)
}

fn split_name(name: &str) -> (String, String) {
    match name.split_once(':') {
        Some((p, l)) => (p.to_string(), l.to_string()),
        None => (String::new(), name.to_string()),
    }
}

fn start_element(
    start: &BytesStart,
    mut in_scope: Vec<(String, String)>,
) -> Result<Element, XmlError> {
    let name = start.name().as_ref().to_string();
    let mut raw_attrs = Vec::new();
    for a in start.attributes().with_checks(true) {
        let a = a.map_err(|e| err(format!("XML attribute: {e}")))?;
        let key = a.key.as_ref().to_string();
        let value = attr_value(&a.value)?;
        if key == "xmlns" {
            in_scope.push((String::new(), value));
        } else if let Some(p) = key.strip_prefix("xmlns:") {
            if value.is_empty() {
                return Err(err("namespace prefixes cannot be undeclared"));
            }
            in_scope.push((p.to_string(), value));
        } else {
            raw_attrs.push((key, value));
        }
    }
    let lookup = |prefix: &str| -> Option<String> {
        in_scope
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.clone())
    };
    let (prefix, local) = split_name(&name);
    let ns = match lookup(&prefix) {
        Some(u) => u,
        None if prefix.is_empty() => String::new(),
        None => return Err(err(format!("undeclared namespace prefix {prefix:?}"))),
    };
    let mut attrs = Vec::new();
    let mut seen = HashSet::new();
    for (key, value) in raw_attrs {
        let (prefix, local) = split_name(&key);
        let ns = if prefix.is_empty() {
            String::new()
        } else {
            lookup(&prefix).ok_or_else(|| err(format!("undeclared namespace prefix {prefix:?}")))?
        };
        if !seen.insert((ns.clone(), local.clone())) {
            return Err(err("duplicate attribute"));
        }
        attrs.push(Attr {
            prefix,
            local,
            ns,
            value,
        });
    }
    Ok(Element {
        prefix,
        local,
        ns,
        attrs,
        in_scope,
        children: Vec::new(),
    })
}

// ---------------------------------------------------------------------------------------------
// Exclusive canonicalization

fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Exclusive XML Canonicalization 1.0 (without comments) of `e` as a document subset rooted
/// there, leaving out `skip` (the signature being checked) wherever it is. `inclusive` is the
/// InclusiveNamespaces prefix list.
pub fn exc_c14n(e: &Element, skip: Option<&Element>, inclusive: &[String]) -> String {
    let mut out = String::new();
    render(e, skip, inclusive, &[], &mut out);
    out
}

fn render(
    e: &Element,
    skip: Option<&Element>,
    inclusive: &[String],
    rendered: &[(String, String)],
    out: &mut String,
) {
    // Namespaces this element must declare: the ones it visibly uses, plus the inclusive
    // prefixes in scope, unless the nearest rendered ancestor already declared them the same.
    let mut needed: Vec<(String, String)> = Vec::new();
    let mut want = |prefix: &str| {
        if prefix == "xml" || needed.iter().any(|(p, _)| p == prefix) {
            return;
        }
        let uri = e.ns_of(prefix).unwrap_or("").to_string();
        let current = rendered
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str());
        let already = match current {
            Some(u) => u == uri,
            // Nothing declared yet: an empty default namespace needs no declaration.
            None => uri.is_empty(),
        };
        if !already {
            needed.push((prefix.to_string(), uri));
        }
    };
    want(&e.prefix);
    for a in &e.attrs {
        if !a.prefix.is_empty() {
            want(&a.prefix);
        }
    }
    for p in inclusive {
        let p = if p == "#default" { "" } else { p.as_str() };
        if e.ns_of(p).is_some() {
            want(p);
        }
    }
    needed.sort_by(|a, b| a.0.cmp(&b.0));

    let qname = if e.prefix.is_empty() {
        e.local.clone()
    } else {
        format!("{}:{}", e.prefix, e.local)
    };
    out.push('<');
    out.push_str(&qname);
    for (p, u) in &needed {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(u, out);
        out.push('"');
    }
    let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| (&a.ns, &a.local).cmp(&(&b.ns, &b.local)));
    for a in attrs {
        out.push(' ');
        if !a.prefix.is_empty() {
            out.push_str(&a.prefix);
            out.push(':');
        }
        out.push_str(&a.local);
        out.push_str("=\"");
        escape_attr(&a.value, out);
        out.push('"');
    }
    out.push('>');

    let mut now_rendered = rendered.to_vec();
    now_rendered.extend(needed);
    for child in &e.children {
        match child {
            Node::Text(t) => escape_text(t, out),
            Node::Element(c) => {
                if skip.is_some_and(|s| std::ptr::eq(s, c)) {
                    continue;
                }
                render(c, skip, inclusive, &now_rendered, out);
            }
        }
    }
    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
}

// ---------------------------------------------------------------------------------------------
// Signatures

/// Reads the RSA key from a PEM certificate (or a PEM public key).
pub fn public_key_from_pem(pem: &str) -> Result<PublicKey, XmlError> {
    use rsa::pkcs8::DecodePublicKey;
    use x509_cert::der::{Decode, Encode};

    let pem = pem.trim();
    if pem.contains("BEGIN PUBLIC KEY") {
        return PublicKey::from_public_key_pem(pem).map_err(|e| err(format!("public key: {e}")));
    }
    let der = if pem.contains("-----BEGIN") {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        STANDARD
            .decode(body.trim())
            .map_err(|_| err("certificate is not valid base64"))?
    } else {
        STANDARD
            .decode(pem.split_whitespace().collect::<String>())
            .map_err(|_| err("certificate is not valid base64"))?
    };
    let cert =
        x509_cert::Certificate::from_der(&der).map_err(|e| err(format!("certificate: {e}")))?;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| err(format!("certificate key: {e}")))?;
    PublicKey::from_public_key_der(&spki).map_err(|e| err(format!("certificate key: {e}")))
}

/// Checks that `signed` (an element with an `ID`) carries a valid enveloped signature by
/// `key` as one of its children, covering exactly it. Returns the Signature element.
pub fn verify_enveloped<'a>(signed: &'a Element, key: &PublicKey) -> Result<&'a Element, XmlError> {
    let mut sigs = signed.children_named(DSIG_NS, "Signature");
    let sig = sigs.next().ok_or_else(|| err("not signed"))?;
    if sigs.next().is_some() {
        return Err(err("more than one signature"));
    }
    let id = signed
        .attr("ID")
        .ok_or_else(|| err("the signed element has no ID"))?;
    let signed_info = sig
        .child(DSIG_NS, "SignedInfo")
        .ok_or_else(|| err("signature has no SignedInfo"))?;

    let c14n = signed_info
        .child(DSIG_NS, "CanonicalizationMethod")
        .and_then(|m| m.attr("Algorithm"))
        .ok_or_else(|| err("no canonicalization method"))?;
    if c14n != EXC_C14N {
        return Err(err(format!("unsupported canonicalization {c14n}")));
    }
    let method = signed_info
        .child(DSIG_NS, "SignatureMethod")
        .and_then(|m| m.attr("Algorithm"))
        .ok_or_else(|| err("no signature method"))?;
    if method != RSA_SHA256 {
        return Err(err(format!("unsupported signature method {method}")));
    }
    let mut refs = signed_info.children_named(DSIG_NS, "Reference");
    let reference = refs
        .next()
        .ok_or_else(|| err("signature has no reference"))?;
    if refs.next().is_some() {
        return Err(err("signature has more than one reference"));
    }
    if reference.attr("URI") != Some(&format!("#{id}")) {
        return Err(err("the signature does not cover the element it is in"));
    }

    let mut inclusive = Vec::new();
    let mut enveloped = false;
    let mut c14n_seen = false;
    if let Some(transforms) = reference.child(DSIG_NS, "Transforms") {
        for t in transforms.children_named(DSIG_NS, "Transform") {
            match t.attr("Algorithm") {
                Some(ENVELOPED) => enveloped = true,
                Some(EXC_C14N) => {
                    c14n_seen = true;
                    if let Some(list) = t
                        .elements()
                        .find(|e| e.local == "InclusiveNamespaces" && e.ns == EXC_C14N)
                        .and_then(|e| e.attr("PrefixList"))
                    {
                        inclusive = list.split_whitespace().map(str::to_string).collect();
                    }
                }
                other => return Err(err(format!("unsupported transform {other:?}"))),
            }
        }
    }
    if !enveloped {
        return Err(err("the signature is not an enveloped signature"));
    }
    let _ = c14n_seen; // exclusive canonicalization is applied either way
    let digest_method = reference
        .child(DSIG_NS, "DigestMethod")
        .and_then(|m| m.attr("Algorithm"))
        .ok_or_else(|| err("no digest method"))?;
    if digest_method != SHA256 {
        return Err(err(format!("unsupported digest {digest_method}")));
    }
    let want_digest = STANDARD
        .decode(
            reference
                .child(DSIG_NS, "DigestValue")
                .ok_or_else(|| err("no digest value"))?
                .text()
                .split_whitespace()
                .collect::<String>(),
        )
        .map_err(|_| err("digest value is not base64"))?;
    let digest = Sha256::digest(exc_c14n(signed, Some(sig), &inclusive).as_bytes());
    if digest.as_slice() != want_digest.as_slice() {
        return Err(err("the signed content has been changed"));
    }

    let si_inclusive: Vec<String> = signed_info
        .child(DSIG_NS, "CanonicalizationMethod")
        .and_then(|m| m.elements().find(|e| e.local == "InclusiveNamespaces"))
        .and_then(|e| e.attr("PrefixList"))
        .map(|l| l.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    let canonical = exc_c14n(signed_info, None, &si_inclusive);
    let sig_bytes = STANDARD
        .decode(
            sig.child(DSIG_NS, "SignatureValue")
                .ok_or_else(|| err("no signature value"))?
                .text()
                .split_whitespace()
                .collect::<String>(),
        )
        .map_err(|_| err("signature value is not base64"))?;
    let signature =
        Signature::try_from(sig_bytes.as_slice()).map_err(|_| err("malformed signature value"))?;
    VerifyingKey::<Sha256>::new(key.clone())
        .verify(canonical.as_bytes(), &signature)
        .map_err(|_| err("the signature does not match the identity provider's key"))?;
    Ok(sig)
}

/// Refuses documents in which two elements share an ID, which signature-wrapping attacks
/// rely on.
pub fn check_unique_ids(root: &Element) -> Result<(), XmlError> {
    let mut seen = HashSet::new();
    for e in root.descendants() {
        for a in &e.attrs {
            if a.ns.is_empty()
                && (a.local == "ID" || a.local == "Id" || a.local == "id")
                && !seen.insert(a.value.clone())
            {
                return Err(err("duplicate ID in document"));
            }
        }
    }
    Ok(())
}

/// Escapes text for building XML.
pub fn escape(s: &str) -> String {
    let mut out = String::new();
    escape_attr(s, &mut out);
    out.replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_dtds_and_bad_documents() {
        assert!(parse(r#"<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>"#).is_err());
        assert!(parse("<a>&x;</a>").is_err());
        assert!(parse("<a></b>").is_err());
        assert!(parse("<a/><b/>").is_err());
        assert!(parse("<p:a/>").is_err());
        assert!(parse(r#"<a x="1" x="2"/>"#).is_err());
    }

    #[test]
    fn text_includes_every_node_and_skips_comments() {
        let e = parse("<a>admin@x<!-- -->.evil.example<![CDATA[!]]>&amp;</a>").unwrap();
        assert_eq!(e.text(), "admin@x.evil.example!&");
    }

    // Examples adapted from the Canonical XML and Exclusive XML Canonicalization
    // recommendations' descriptions of their rules.
    #[test]
    fn canonical_form() {
        let doc = parse(
            "<?xml version=\"1.0\"?>\r\n<doc xmlns=\"http://d\" xmlns:a=\"http://a\" xmlns:u=\"http://unused\">\r\n   <e1   />\r\n   <e2 b='2' a:x=\"y\"  c=\"&#x9;tab\" d=\"line\nbreak\">A &lt; B &amp; &#x3E;</e2>\r\n</doc>",
        )
        .unwrap();
        assert_eq!(
            exc_c14n(&doc, None, &[]),
            "<doc xmlns=\"http://d\">\n   <e1></e1>\n   <e2 xmlns:a=\"http://a\" b=\"2\" c=\"&#x9;tab\" d=\"line break\" a:x=\"y\">A &lt; B &amp; &gt;</e2>\n</doc>"
        );
        // A subset: namespaces come from the ancestors that are left out.
        let Node::Element(e2) = &doc.children[3] else {
            panic!()
        };
        assert_eq!(
            exc_c14n(e2, None, &[]),
            "<e2 xmlns=\"http://d\" xmlns:a=\"http://a\" b=\"2\" c=\"&#x9;tab\" d=\"line break\" a:x=\"y\">A &lt; B &amp; &gt;</e2>"
        );
        assert_eq!(
            exc_c14n(e2, None, &["u".into()]),
            "<e2 xmlns=\"http://d\" xmlns:a=\"http://a\" xmlns:u=\"http://unused\" b=\"2\" c=\"&#x9;tab\" d=\"line break\" a:x=\"y\">A &lt; B &amp; &gt;</e2>"
        );
        // Redeclaring the default namespace as empty is kept when it changes something.
        let d = parse(r#"<a xmlns="http://x"><b xmlns=""><c/></b></a>"#).unwrap();
        assert_eq!(
            exc_c14n(&d, None, &[]),
            r#"<a xmlns="http://x"><b xmlns=""><c></c></b></a>"#
        );
    }
}
