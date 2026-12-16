//! End-to-end tests of Phase 21 Supply chain:
//! - SBOM generation from the lockfiles in a repository commit, components and licenses
//! - uploads of CycloneDX and SPDX documents, the component search across SBOMs
//! - OSV advisories: import, matching, ignoring and reopening findings, withdrawal by deletion
//! - signed attestations: verified independently with the published public key, still valid
//!   after key rotation, and policy verification
//! - permissions: readers can look but not change, only administrators manage advisories

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use ed25519_dalek::Verifier;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::for_tests(dir.path(), &url, true);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
    Env { url, _dir: dir }
}

fn browser() -> Client {
    Client::builder().cookie_store(true).build().unwrap()
}

impl Env {
    async fn call(
        &self,
        c: &Client,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = c.request(method.parse().unwrap(), format!("{}{path}", self.url));
        req = match body {
            Some(b) => req.json(&b),
            None => req.header("X-Bytewharf-Request", "1"),
        };
        let res = req.send().await.unwrap();
        let status = res.status();
        (status, res.json().await.unwrap_or(Value::Null))
    }

    async fn ok(&self, c: &Client, method: &str, path: &str, body: Option<Value>) -> Value {
        let (status, v) = self.call(c, method, path, body).await;
        assert!(status.is_success(), "{method} {path}: {status} {v}");
        v
    }

    async fn signup(&self, name: &str) -> Client {
        let c = browser();
        self.ok(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({"username": name, "email": format!("{name}@example.com"), "password": "correct horse battery staple"})),
        )
        .await;
        c
    }

    async fn commit(&self, c: &Client, path: &str, content: &str) {
        self.ok(
            c,
            "PUT",
            "/api/v1/projects/shop/repos/web/files",
            Some(json!({"branch": "main", "path": path, "content": content, "message": format!("add {path}")})),
        )
        .await;
    }
}

const PACKAGE_LOCK: &str = r#"{
  "name": "web", "lockfileVersion": 3,
  "packages": {
    "": {"name": "web"},
    "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
    "node_modules/minimist": {"version": "1.2.8", "license": "MIT", "dev": true}
  }
}"#;

const CARGO_LOCK: &str = r#"version = 3

[[package]]
name = "web-worker"
version = "0.1.0"

[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

fn advisories() -> Value {
    json!({"vulns": [
        {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command injection in lodash",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        },
        {
            "id": "RUSTSEC-2021-0003",
            "summary": "Buffer overflow in SmallVec::insert_many",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "crates.io", "name": "smallvec"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.6.3"}, {"fixed": "0.6.14"}, {"introduced": "1.0.0"}, {"fixed": "1.6.1"}]}]}]
        },
        {
            "id": "GHSA-not-affected",
            "summary": "An older minimist problem",
            "database_specific": {"severity": "MODERATE"},
            "affected": [{"package": {"ecosystem": "npm", "name": "minimist"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}]}]
        }
    ]})
}

/// Checks a DSSE envelope's signature with a public key, the way an outside verifier would.
fn signature_ok(envelope: &Value, public_b64: &str) -> bool {
    let payload = STANDARD
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    let pt = envelope["payloadType"].as_str().unwrap();
    let mut pae = format!("DSSEv1 {} {} {} ", pt.len(), pt, payload.len()).into_bytes();
    pae.extend_from_slice(&payload);
    let key: [u8; 32] = STANDARD.decode(public_b64).unwrap().try_into().unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
    let sig = STANDARD
        .decode(envelope["signatures"][0]["sig"].as_str().unwrap())
        .unwrap();
    let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
    key.verify(&pae, &sig).is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn sboms_vulnerabilities_and_signed_attestations() {
    let env = start().await;
    let admin = env.signup("root").await;
    let bob = env.signup("bob").await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "shop"})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/shop/repos",
        Some(json!({"slug": "web"})),
    )
    .await;
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/shop/members/bob",
        Some(json!({"role": "reader"})),
    )
    .await;
    env.commit(&admin, "package-lock.json", PACKAGE_LOCK).await;
    env.commit(&admin, "worker/Cargo.lock", CARGO_LOCK).await;
    env.commit(&admin, "node_modules/x/package-lock.json", PACKAGE_LOCK)
        .await;

    // Generate from the default branch: both lockfiles, not the vendored one; the workspace's
    // own crate is not a dependency.
    let created = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/sboms/generate",
            Some(json!({"repo": "web"})),
        )
        .await;
    assert_eq!(
        created["files"],
        json!(["package-lock.json", "worker/Cargo.lock"]),
        "{created}"
    );
    let sbom = &created["sbom"];
    assert_eq!(sbom["componentCount"], 3);
    assert_eq!(sbom["subjectName"], "shop/web");
    assert_eq!(sbom["commitSha"].as_str().unwrap().len(), 40);
    let id = sbom["id"].as_i64().unwrap();
    assert_eq!(created["findings"], 0, "no advisories yet");
    let (s, _) = env
        .call(
            &admin,
            "POST",
            "/api/v1/projects/shop/sboms/generate",
            Some(json!({"repo": "web", "ref": "nope"})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let detail = env
        .ok(
            &bob,
            "GET",
            &format!("/api/v1/projects/shop/sboms/{id}"),
            None,
        )
        .await;
    let purls: Vec<&str> = detail["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    assert!(purls.contains(&"pkg:npm/lodash@4.17.20"), "{purls:?}");
    assert!(purls.contains(&"pkg:cargo/smallvec@1.6.0"), "{purls:?}");
    assert_eq!(detail["licenses"]["MIT"], 2);
    let doc = Client::new()
        .get(format!(
            "{}/api/v1/projects/shop/sboms/{id}/document",
            env.url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(doc.status(), StatusCode::NOT_FOUND, "private project");

    // Uploads: an SPDX document for a package.
    let spdx = json!({
        "spdxVersion": "SPDX-2.3",
        "packages": [{"name": "requests", "versionInfo": "2.19.0", "licenseConcluded": "Apache-2.0",
            "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.19.0"}]}]
    });
    let (s, _) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/shop/sboms",
            Some(json!({"subjectKind": "package", "subjectName": "api", "document": spdx})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "readers cannot upload");
    let up = env
        .ok(&admin, "POST", "/api/v1/projects/shop/sboms",
            Some(json!({"subjectKind": "package", "subjectName": "api", "subjectVersion": "1.0", "document": spdx})))
        .await;
    assert_eq!(up["sbom"]["format"], "spdx");
    let (s, _) = env
        .call(
            &admin,
            "POST",
            "/api/v1/projects/shop/sboms",
            Some(json!({"subjectKind": "package", "subjectName": "x", "document": {"hello": 1}})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let uses = env
        .ok(
            &bob,
            "GET",
            "/api/v1/projects/shop/components?q=lodash",
            None,
        )
        .await;
    assert_eq!(uses.as_array().unwrap().len(), 1, "{uses}");

    // Advisories: administrators only.
    let (s, _) = env
        .call(&bob, "POST", "/api/v1/advisories", Some(advisories()))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let imported = env
        .ok(&admin, "POST", "/api/v1/advisories", Some(advisories()))
        .await;
    assert_eq!(imported["imported"], 3);
    let mut findings = Value::Null;
    for _ in 0..100 {
        findings = env
            .ok(&bob, "GET", "/api/v1/projects/shop/vulnerabilities", None)
            .await;
        if findings.as_array().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let list = findings.as_array().unwrap();
    assert_eq!(
        list.len(),
        2,
        "lodash and smallvec, not the fixed minimist: {findings}"
    );
    let smallvec = list
        .iter()
        .find(|f| f["componentName"] == "smallvec")
        .unwrap();
    assert_eq!(smallvec["severity"], "critical", "from the CVSS vector");
    assert_eq!(smallvec["fixedVersion"], "1.6.1");
    let lodash = list
        .iter()
        .find(|f| f["componentName"] == "lodash")
        .unwrap();
    assert_eq!(lodash["severity"], "high");
    let search = env
        .ok(&bob, "GET", "/api/v1/advisories?q=CVE-2021-23337", None)
        .await;
    assert_eq!(search["total"], 3, "the size of the database");
    assert_eq!(search["advisories"].as_array().unwrap().len(), 1);

    // Ignoring needs a reason and survives a rescan.
    let fid = lodash["id"].as_i64().unwrap();
    let path = format!("/api/v1/projects/shop/vulnerabilities/{fid}");
    let (s, _) = env
        .call(&admin, "PATCH", &path, Some(json!({"status": "ignored"})))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = env
        .call(
            &bob,
            "PATCH",
            &path,
            Some(json!({"status": "ignored", "reason": "x"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    env.ok(
        &admin,
        "PATCH",
        &path,
        Some(json!({"status": "ignored", "reason": "not reachable"})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        &format!("/api/v1/projects/shop/sboms/{id}/scan"),
        None,
    )
    .await;
    let open = env
        .ok(
            &bob,
            "GET",
            "/api/v1/projects/shop/vulnerabilities?status=open",
            None,
        )
        .await;
    assert_eq!(open.as_array().unwrap().len(), 1);
    let ignored = env
        .ok(
            &bob,
            "GET",
            "/api/v1/projects/shop/vulnerabilities?status=ignored",
            None,
        )
        .await;
    assert_eq!(ignored[0]["ignoreReason"], "not reachable");
    let sboms = env
        .ok(&bob, "GET", "/api/v1/projects/shop/sboms", None)
        .await;
    let generated = sboms
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap();
    assert_eq!(generated["openFindings"]["critical"], 1);
    assert_eq!(generated["openFindings"]["high"], 0);

    // Attestations: signed with a key anyone with access can check.
    let digest = format!("sha256:{}", "ab".repeat(32));
    let (s, _) = env
        .call(&admin, "POST", "/api/v1/projects/shop/attestations",
            Some(json!({"subjectName": "app.tar", "subjectDigest": "md5:abc", "predicateType": "https://example.com/test", "predicate": {}})))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let a = env
        .ok(&admin, "POST", "/api/v1/projects/shop/attestations",
            Some(json!({"subjectName": "app.tar", "subjectDigest": digest, "predicateType": "https://example.com/test-result/v1", "predicate": {"passed": 120}})))
        .await;
    let keys = env
        .ok(&bob, "GET", "/api/v1/projects/shop/supply-chain/keys", None)
        .await;
    assert_eq!(keys.as_array().unwrap().len(), 1);
    let key = keys[0]["publicKey"].as_str().unwrap().to_string();
    assert!(
        keys[0]["pem"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );
    assert!(signature_ok(&a["envelope"], &key));
    let statement: Value = serde_json::from_slice(
        &STANDARD
            .decode(a["envelope"]["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["subject"][0]["digest"]["sha256"], "ab".repeat(32));
    let mut tampered = a["envelope"].clone();
    tampered["payload"] = json!(
        STANDARD.encode(
            serde_json::to_vec(
                &json!({"subject": [{"name": "other", "digest": {"sha256": "cd".repeat(32)}}]})
            )
            .unwrap()
        )
    );
    assert!(!signature_ok(&tampered, &key));

    // Verification: a test result is not provenance.
    let v = env
        .ok(
            &bob,
            "POST",
            "/api/v1/projects/shop/supply-chain/verify",
            Some(json!({"digest": digest})),
        )
        .await;
    assert_eq!(v["verified"], false);
    assert_eq!(v["attestations"][0]["signatureValid"], true);
    assert!(
        v["reasons"][0].as_str().unwrap().contains("provenance"),
        "{v}"
    );
    let v = env
        .ok(
            &bob,
            "POST",
            "/api/v1/projects/shop/supply-chain/verify",
            Some(json!({"digest": digest, "policy": {"requireProvenance": false}})),
        )
        .await;
    assert_eq!(v["verified"], true, "{v}");
    let v = env
        .ok(&bob, "POST", "/api/v1/projects/shop/supply-chain/verify",
            Some(json!({"digest": format!("sha256:{}", "00".repeat(32)), "policy": {"requireProvenance": false}})))
        .await;
    assert_eq!(v["verified"], false, "nothing signed about it");

    // An SBOM uploaded for a digest is signed too, and its findings count against the digest.
    env.ok(&admin, "POST", "/api/v1/projects/shop/sboms",
        Some(json!({"subjectKind": "artifact", "subjectName": "app.tar", "subjectDigest": digest,
            "document": {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
                {"type": "library", "name": "smallvec", "version": "1.5.0", "purl": "pkg:cargo/smallvec@1.5.0"}]}})))
        .await;
    let v = env
        .ok(&bob, "POST", "/api/v1/projects/shop/supply-chain/verify",
            Some(json!({"digest": digest, "policy": {"requireProvenance": false, "requireSbom": true}})))
        .await;
    assert_eq!(v["sbom"], true);
    assert_eq!(v["vulnerabilities"]["critical"], 1);
    assert_eq!(v["verified"], false, "{v}");
    let v = env
        .ok(
            &bob,
            "POST",
            "/api/v1/projects/shop/supply-chain/verify",
            Some(
                json!({"digest": digest, "policy": {"requireProvenance": false, "failOn": "none"}}),
            ),
        )
        .await;
    assert_eq!(v["verified"], true, "{v}");

    // Rotation: the new key signs, the old one still verifies what it signed.
    let (s, _) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/shop/supply-chain/keys/rotate",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let new_key = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/supply-chain/keys/rotate",
            None,
        )
        .await;
    let keys = env
        .ok(&bob, "GET", "/api/v1/projects/shop/supply-chain/keys", None)
        .await;
    assert_eq!(
        keys.as_array()
            .unwrap()
            .iter()
            .filter(|k| k["active"] == true)
            .count(),
        1
    );
    let b = env
        .ok(&admin, "POST", "/api/v1/projects/shop/attestations",
            Some(json!({"subjectName": "app.tar", "subjectDigest": digest, "predicateType": "https://example.com/review/v1", "predicate": {"ok": true}})))
        .await;
    assert_eq!(b["keyId"], new_key["keyId"]);
    assert!(signature_ok(
        &b["envelope"],
        new_key["publicKey"].as_str().unwrap()
    ));
    let v = env
        .ok(
            &bob,
            "POST",
            "/api/v1/projects/shop/supply-chain/verify",
            Some(
                json!({"digest": digest, "policy": {"requireProvenance": false, "failOn": "none"}}),
            ),
        )
        .await;
    assert!(
        v["attestations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["signatureValid"] == true),
        "{v}"
    );

    // Deleting an advisory clears its findings once the rescan runs; deleting an SBOM too.
    let all = env
        .ok(&admin, "GET", "/api/v1/advisories?q=RUSTSEC", None)
        .await;
    let adv = all["advisories"][0]["id"].as_i64().unwrap();
    env.ok(&admin, "DELETE", &format!("/api/v1/advisories/{adv}"), None)
        .await;
    let mut left = usize::MAX;
    for _ in 0..100 {
        let f = env
            .ok(&bob, "GET", "/api/v1/projects/shop/vulnerabilities", None)
            .await;
        left = f.as_array().unwrap().len();
        if left == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(left, 1, "only the ignored lodash finding stays");
    env.ok(
        &admin,
        "DELETE",
        &format!("/api/v1/projects/shop/sboms/{id}"),
        None,
    )
    .await;
    let f = env
        .ok(&bob, "GET", "/api/v1/projects/shop/vulnerabilities", None)
        .await;
    assert!(f.as_array().unwrap().is_empty());
}
