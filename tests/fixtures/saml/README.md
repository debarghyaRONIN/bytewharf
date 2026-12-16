SAML responses signed by an independent XML Signature implementation (the `xml-crypto`
package for Node.js, exclusive canonicalization, RSA-SHA256), and the identity provider's
self-signed certificate. `src/sso/saml.rs` checks that Bytewharf accepts them and refuses
them once changed. The private key is not kept.
