use bundle_secrets::*;

#[test]
fn cloudinary_secret_confirmed_in_use() {
    let js = "const CLOUDINARY_API_SECRET = \"aB3dEf7hIjKlMnOpQrStUvWxYz0123456789abcd\";\nreturn cloudinary.utils.api_sign_request(params, CLOUDINARY_API_SECRET);";
    let f = scan_bundle("app.js", js);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, "cloudinary-api-secret");
    assert_eq!(f[0].confidence, "CONFIRMED-IN-USE");
    assert!(!f[0].redacted.contains("Ef7h"));
}

#[test]
fn candidate_when_unused() {
    let js = "const api_key = \"Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk\";";
    let f = scan_bundle("app.js", js);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].confidence, "CANDIDATE");
}

#[test]
fn prefixed_tokens() {
    // Fixtures assembled at runtime so no secret-shaped literal sits in source.
    let js = format!("a=\"{}{}\"; b=\"{}{}\"; c=\"{}{}\";",
        "AKIA", "IOSFODNN7EXAMPLE", "sk_li", "ve_51H7FakeSecretKeyValue1234567890",
        "gh", "p_1234567890abcdefghijklmnopqrstuv");
    let f = scan_bundle("x.js", &js);
    // AKIA...EXAMPLE is a placeholder and must be skipped
    assert!(f.iter().all(|x| x.kind != "aws-access-key-id"));
    assert!(f.iter().any(|x| x.kind == "stripe-secret-key"));
    assert!(f.iter().any(|x| x.kind == "github-token"));
}

#[test]
fn aws_key_real_shape() {
    let f = scan_bundle("x.js", &format!("k=\"{}{}\"", "AKIA", "ZZZZZZZZZZZZZZZZ"));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, "aws-access-key-id");
}

#[test]
fn pem_and_bearer() {
    let js = "-----BEGIN RSA PRIVATE KEY-----\nheaders: { Authorization: \"Bearer abcdef1234567890ABCDEF\" }";
    let f = scan_bundle("x.js", js);
    assert!(f.iter().any(|x| x.kind == "pem-private-key" && x.severity == "Critical"));
    assert!(f.iter().any(|x| x.kind == "bearer-token"));
}

#[test]
fn jwt_needs_dots() {
    assert!(scan_bundle("x.js", "t=\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\"").is_empty());
    let f = scan_bundle("x.js", "t=\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart\"");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, "jwt");
}

#[test]
fn clean_bundle_no_findings() {
    assert!(scan_bundle("x.js", "console.log('hello world'); const x = 42;").is_empty());
}

#[test]
fn discover_scripts_and_inline() {
    let html = "<script src=\"/app.js\"></script><link rel=\"modulepreload\" href=\"/chunk.mjs\"><script>const CONFIG_SECRET = \"aB3dEf7hIjKlMnOpQrStUv\";</script>";
    let (urls, inline) = discover_scripts(html);
    assert_eq!(urls, vec!["/app.js".to_string(), "/chunk.mjs".to_string()]);
    assert_eq!(inline.len(), 1);
}

#[test]
fn chunks_and_sourcemap() {
    let js = "import(\"./chunk-abc.js\"); import x from \"./lib.mjs\";\n//# sourceMappingURL=app.js.map";
    assert_eq!(discover_chunks(js).len(), 2);
    assert_eq!(source_map_url(js).unwrap(), "app.js.map");
}

#[test]
fn sources_content_extraction() {
    let map = "{\"sourcesContent\":[\"const a=1;\",\"line1\\nline2\"]}";
    let s = sources_content(map);
    assert_eq!(s.len(), 2);
    assert_eq!(s[1], "line1\nline2");
}

#[test]
fn resolve_relative_urls() {
    assert_eq!(resolve_url("https://ex.com/a/b/page.html", "../app.js"), "https://ex.com/a/app.js");
    assert_eq!(resolve_url("https://ex.com/a/", "/x.js"), "https://ex.com/x.js");
    assert_eq!(resolve_url("https://ex.com/", "//cdn.ex.com/y.js"), "https://cdn.ex.com/y.js");
}

#[test]
fn json_output_redacted() {
    let f = scan_bundle("app.js", "const api_secret = \"Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk\";");
    let j = to_json("https://ex.com", &["app.js".into()], &f);
    assert!(j.contains("generic-secret-assignment"));
    assert!(!j.contains("Zx9Qw8Er7"));
}

#[test]
fn evidence_does_not_leak_other_secret_on_usage_line() {
    // The usage line for api_key also carries a full Bearer token. The
    // generic-secret finding's evidence must not print that token: the
    // README promise is that a full secret value is never printed.
    let bearer = format!("{}{}", "abcdef1234567890", "ABCDEFXYZ");
    let js = format!(
        "const api_key = \"Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk\";\nfetch(\"/x\", {{headers: {{Authorization: \"Bearer {}\", \"X-Key\": api_key}}}});",
        bearer
    );
    let f = scan_bundle("app.js", &js);
    assert!(f.iter().any(|x| x.kind == "generic-secret-assignment"));
    for x in &f {
        assert!(!x.evidence.contains(&bearer), "evidence leaked bearer token: {}", x.evidence);
        assert!(!x.evidence.contains("1234567890ABCDEFXYZ"), "evidence leaked bearer tail: {}", x.evidence);
        assert!(!x.evidence.contains("Qw8Er7Ty6Ui5"), "evidence leaked api_key tail: {}", x.evidence);
    }
    let j = to_json("https://ex.com", &["app.js".into()], &f);
    assert!(!j.contains(&bearer));
}

#[test]
fn evidence_does_not_leak_second_secret_on_same_line() {
    let js = format!("a=\"{}{}\"; b=\"{}{}\";",
        "sk_li", "ve_51H7FakeSecretKeyValue1234567890",
        "gh", "p_1234567890abcdefghijklmnopqrstuv");
    let f = scan_bundle("x.js", &js);
    assert_eq!(f.len(), 2);
    for x in &f {
        assert!(!x.evidence.contains("51H7FakeSecretKeyValue"), "evidence leaked stripe tail: {}", x.evidence);
        assert!(!x.evidence.contains("1234567890abcdefghij"), "evidence leaked github tail: {}", x.evidence);
    }
}

#[test]
fn evidence_truncation_does_not_leak_partial_secret() {
    // Evidence is truncated to 160 chars; a secret crossing that boundary
    // must not leak its visible prefix beyond the 4 chars redact() keeps.
    let value = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk";
    let name = format!("{}_api_secret", "x".repeat(130));
    let js = format!("const {} = \"{}\";", name, value);
    let f = scan_bundle("app.js", &js);
    assert_eq!(f.len(), 1);
    assert!(!f[0].evidence.contains(&value[..9]),
        "evidence leaked partial secret: {}", f[0].evidence);
}

#[test]
fn evidence_masks_bearer_token_below_finding_threshold() {
    // A Bearer token too short to be its own finding still must not be
    // printed in full inside another finding's evidence line.
    let js = "const api_key = \"Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk\";\nfetch(\"/x\", {headers: {Authorization: \"Bearer shorttoken123\", \"X-Key\": api_key}});";
    let f = scan_bundle("app.js", js);
    assert_eq!(f.len(), 1);
    assert!(!f[0].evidence.contains("shorttoken123"),
        "evidence leaked short bearer token: {}", f[0].evidence);
}
