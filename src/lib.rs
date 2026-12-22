//! bundle-secrets (Rust edition): find hardcoded secrets in shipped JS
//! bundles and check whether the app's own code actually uses them.
//! Zero dependencies; secrets are always redacted in output.

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub kind: &'static str,
    pub severity: &'static str,
    pub bundle: String,
    pub line: usize,
    pub redacted: String,
    pub confidence: &'static str, // CONFIRMED-IN-USE | CANDIDATE
    pub evidence: String,
}

pub fn redact(v: &str) -> String {
    let keep: String = v.chars().take(4).collect();
    format!("{}{}", keep, "*".repeat(v.chars().count().saturating_sub(4).max(4)))
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
}

/// Extract a token starting at byte index, up to max_len token chars.
fn token_at(s: &str, start: usize, max_len: usize) -> &str {
    let b = s.as_bytes();
    let mut end = start;
    while end < b.len() && end - start < max_len && is_token_char(b[end]) {
        end += 1;
    }
    &s[start..end]
}

fn placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    ["example", "placeholder", "your-", "your_", "xxxx", "changeme", "dummy", "test1234", "redacted"]
        .iter().any(|p| l.contains(p))
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 128];
    for c in s.bytes() { if (c as usize) < 128 { counts[c as usize] += 1; } }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

struct Rule { kind: &'static str, severity: &'static str, prefixes: &'static [&'static str], min_len: usize, max_len: usize }

const RULES: &[Rule] = &[
    Rule { kind: "aws-access-key-id", severity: "High", prefixes: &["AKIA", "ASIA"], min_len: 20, max_len: 20 },
    Rule { kind: "gcp-api-key", severity: "High", prefixes: &["AIza"], min_len: 35, max_len: 45 },
    Rule { kind: "stripe-secret-key", severity: "High", prefixes: &["sk_live_", "rk_live_"], min_len: 24, max_len: 120 },
    Rule { kind: "github-token", severity: "High", prefixes: &["ghp_", "gho_", "github_pat_"], min_len: 30, max_len: 120 },
    Rule { kind: "slack-token", severity: "High", prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"], min_len: 20, max_len: 120 },
    Rule { kind: "sendgrid-api-key", severity: "High", prefixes: &["SG."], min_len: 40, max_len: 80 },
    Rule { kind: "jwt", severity: "Medium", prefixes: &["eyJ"], min_len: 40, max_len: 600 },
];

const SINKS: &[&str] = &["sign", "authorization", "fetch(", "axios", "headers", "crypto", "createhmac", "init(", "apikey", "api_key", "secretkey", "secret_key", "bearer"];

/// Variable name assigned on a line, e.g. `const FOO_SECRET = "..."`.
fn assigned_var(line: &str) -> Option<String> {
    let eq = line.find('=')?;
    let lhs = line[..eq].trim().trim_end_matches(':').trim();
    let name = lhs.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.')).next()?;
    if name.len() >= 3 && name.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '$').unwrap_or(false) {
        Some(name.rsplit('.').next().unwrap_or(name).to_string())
    } else { None }
}

fn usage_evidence(lines: &[&str], var: Option<&str>, value: &str, own_line: usize) -> Option<String> {
    for (i, line) in lines.iter().enumerate() {
        let low = line.to_ascii_lowercase();
        let sink = SINKS.iter().any(|s| low.contains(s));
        if !sink { continue; }
        if let Some(v) = var {
            if i != own_line && line.contains(v) {
                return Some(line.trim().chars().take(160).collect());
            }
        }
        if line.contains(value) && (low.contains("authorization") || low.contains("bearer") || low.contains("sign")) {
            return Some(line.trim().chars().take(160).collect());
        }
    }
    None
}

/// Mask every known secret value in an evidence line, not just the finding's
/// own value. An evidence line can carry a second secret (e.g. a Bearer
/// token next to the variable whose use is being shown), and evidence is
/// truncated to 160 chars, so a secret crossing that boundary would leak
/// its visible prefix. Bearer tokens are masked even when too short to be
/// findings of their own. The README promise is that a full secret value
/// is never printed; this keeps that true for evidence too.
fn sanitize_evidence(evidence: &str, raw_values: &[String]) -> String {
    let mut s = evidence.to_string();
    let mut raws: Vec<&String> = raw_values.iter().filter(|v| v.len() > 4).collect();
    raws.sort_by_key(|v| std::cmp::Reverse(v.len()));
    for raw in raws {
        s = s.replace(raw.as_str(), &redact(raw));
        // Partial value left at the truncation boundary: the evidence ends
        // with a prefix of the secret longer than the 4 chars redact keeps.
        for k in (5..raw.len()).rev() {
            if let Some(prefix) = raw.get(..k) {
                if s.ends_with(prefix) {
                    s.truncate(s.len() - k);
                    s.push_str(&redact(raw));
                    break;
                }
            }
        }
    }
    // Mask any remaining Bearer token, finding or not.
    let mut from = 0;
    while let Some(pos) = s[from..].to_ascii_lowercase().find("bearer ") {
        let start = from + pos + 7;
        let tok = token_at(&s, start, 200).to_string();
        if tok.len() > 4 {
            let masked = redact(&tok);
            s.replace_range(start..start + tok.len(), &masked);
            from = start + masked.len();
        } else {
            from = start + tok.len().max(1);
        }
        if from >= s.len() { break; }
    }
    s
}

/// Scan one bundle's text. `name` is the bundle URL/path for reporting.
pub fn scan_bundle(name: &str, text: &str) -> Vec<Finding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<Finding> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    let mut push = |kind, severity, line_idx: usize, value: &str, out: &mut Vec<Finding>| {
        if placeholder(value) || seen.iter().any(|s| s == value) { return; }
        seen.push(value.to_string());
        let var = assigned_var(lines[line_idx]);
        let ev = usage_evidence(&lines, var.as_deref(), value, line_idx);
        out.push(Finding {
            kind, severity, bundle: name.to_string(), line: line_idx + 1,
            redacted: redact(value),
            confidence: if ev.is_some() { "CONFIRMED-IN-USE" } else { "CANDIDATE" },
            evidence: ev.unwrap_or_else(|| lines[line_idx].trim().chars().take(160).collect::<String>())
                .replace(value, &redact(value)),
        });
    };

    for (i, line) in lines.iter().enumerate() {
        // PEM private key
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            push("pem-private-key", "Critical", i, "-----BEGIN-PRIVATE-KEY-----", &mut out);
        }
        // Prefixed token rules
        for rule in RULES {
            for p in rule.prefixes {
                let mut from = 0;
                while let Some(pos) = line[from..].find(p) {
                    let start = from + pos;
                    // word boundary before prefix
                    if start == 0 || !line.as_bytes()[start - 1].is_ascii_alphanumeric() {
                        let tok = token_at(line, start, rule.max_len);
                        let tok = if rule.kind == "jwt" { tok } else { tok.trim_end_matches('.') };
                        let valid = tok.len() >= rule.min_len
                            && (rule.kind != "jwt" || tok.matches('.').count() >= 2)
                            && (rule.kind != "aws-access-key-id" || tok.len() == 20);
                        if valid { push(rule.kind, rule.severity, i, tok, &mut out); }
                    }
                    from = start + p.len();
                }
            }
        }
        // Bearer token in Authorization header
        let low = line.to_ascii_lowercase();
        if let Some(pos) = low.find("bearer ") {
            let tok = token_at(line, pos + 7, 200);
            if tok.len() >= 16 { push("bearer-token", "High", i, tok, &mut out); }
        }
        // Generic / Cloudinary-style secret assignment
        if let Some(var) = assigned_var(line) {
            let vlow = var.to_ascii_lowercase();
            if ["secret", "api_key", "apikey", "access_key", "private_key", "auth_token"].iter().any(|k| vlow.contains(k)) {
                for q in ['"', '\'', '`'] {
                    if let Some(s) = line.find(q) {
                        if let Some(e) = line[s + 1..].find(q) {
                            let val = &line[s + 1..s + 1 + e];
                            if val.len() >= 16 && !val.contains(' ') && entropy(val) >= 3.2 {
                                let kind = if low.contains("cloudinary") { "cloudinary-api-secret" } else { "generic-secret-assignment" };
                                let sev = if kind == "cloudinary-api-secret" { "High" } else { "Medium" };
                                push(kind, sev, i, val, &mut out);
                            }
                        }
                    }
                }
            }
        }
    }
    for f in &mut out {
        f.evidence = sanitize_evidence(&f.evidence, &seen);
    }
    out
}

/// Discover script URLs + inline scripts in an HTML page.
pub fn discover_scripts(html: &str) -> (Vec<String>, Vec<String>) {
    let mut urls = Vec::new();
    let mut inline = Vec::new();
    let low = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = low[from..].find("<script") {
        let start = from + pos;
        let Some(tag_end) = html[start..].find('>') else { break };
        let tag = &html[start..start + tag_end];
        if let Some(src) = attr(tag, "src") {
            urls.push(src);
        } else if let Some(close) = low[start + tag_end..].find("</script>") {
            let body = &html[start + tag_end + 1..start + tag_end + close];
            if body.trim().len() > 20 { inline.push(body.to_string()); }
        }
        from = start + tag_end + 1;
    }
    // modulepreload / preload as=script
    let mut from = 0;
    while let Some(pos) = low[from..].find("<link") {
        let start = from + pos;
        let Some(tag_end) = html[start..].find('>') else { break };
        let tag = &html[start..start + tag_end];
        let tlow = tag.to_ascii_lowercase();
        if tlow.contains("modulepreload") || (tlow.contains("preload") && tlow.contains("script")) {
            if let Some(href) = attr(tag, "href") { urls.push(href); }
        }
        from = start + tag_end + 1;
    }
    urls.retain(|u| {
        let p = u.split(['?', '#']).next().unwrap_or(u);
        p.ends_with(".js") || p.ends_with(".mjs") || p.ends_with(".cjs") || !p.rsplit('/').next().unwrap_or("").contains('.')
    });
    urls.sort(); urls.dedup();
    (urls, inline)
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let low = tag.to_ascii_lowercase();
    let pos = low.find(&format!("{}=", name))?;
    let rest = &tag[pos + name.len() + 1..];
    let rest = rest.trim_start();
    if let Some(q) = rest.chars().next() {
        if q == '"' || q == '\'' {
            let end = rest[1..].find(q)?;
            return Some(rest[1..1 + end].to_string());
        }
    }
    Some(rest.split_whitespace().next()?.trim_end_matches('>').to_string())
}

/// Literal import chunk specifiers in a bundle.
pub fn discover_chunks(js: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pat in ["from \"", "from '", "from\"", "from'", "import \"", "import '", "import\"", "import'", "import(\"", "import('"] {
        let mut from = 0;
        while let Some(pos) = js[from..].find(pat) {
            let start = from + pos + pat.len();
            let q = pat.chars().last().unwrap();
            if let Some(end) = js[start..].find(q) {
                let spec = &js[start..start + end];
                if (spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/'))
                    && (spec.ends_with(".js") || spec.ends_with(".mjs") || spec.ends_with(".cjs")) {
                    out.push(spec.to_string());
                }
            }
            from = start;
        }
    }
    out.sort(); out.dedup();
    out
}

pub fn source_map_url(js: &str) -> Option<String> {
    let pos = js.rfind("sourceMappingURL=")?;
    Some(js[pos + 17..].split_whitespace().next()?.trim().to_string())
}

/// Extract sourcesContent strings from a source map JSON (simple scanner).
pub fn sources_content(map_json: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(pos) = map_json.find("\"sourcesContent\"") else { return out };
    let rest = &map_json[pos..];
    let Some(arr) = rest.find('[') else { return out };
    let mut chars = rest[arr..].chars().peekable();
    while let Some(c) = chars.next() {
        if c == ']' { break; }
        if c == '"' {
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => match chars.next() {
                        Some('n') => s.push('\n'), Some('t') => s.push('\t'),
                        Some('r') => s.push('\r'), Some(other) => s.push(other),
                        None => break,
                    },
                    '"' => break,
                    _ => s.push(ch),
                }
            }
            if !s.is_empty() { out.push(s); }
        }
    }
    out
}

/// Resolve a possibly-relative URL against a base URL.
pub fn resolve_url(base: &str, rel: &str) -> String {
    if rel.starts_with("http://") || rel.starts_with("https://") { return rel.to_string(); }
    let Some(scheme_end) = base.find("://") else { return rel.to_string() };
    let after = &base[scheme_end + 3..];
    let host = after.split('/').next().unwrap_or("");
    let origin = format!("{}://{}", &base[..scheme_end], host);
    if let Some(stripped) = rel.strip_prefix("//") {
        return format!("{}://{}", &base[..scheme_end], stripped);
    }
    if rel.starts_with('/') { return format!("{}{}", origin, rel); }
    let path_full = after.split(['?', '#']).next().unwrap_or("");
    let path = path_full.strip_prefix(host).unwrap_or(path_full);
    let dir = match path.rfind('/') { Some(i) => &path[..i + 1], None => "/" };
    // normalize ../ and ./
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for seg in rel.split('/') {
        match seg { ".." => { parts.pop(); } "." | "" => {} s => parts.push(s) }
    }
    format!("{}/{}", origin, parts.join("/"))
}

pub fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t")
}

pub fn to_json(target: &str, bundles: &[String], findings: &[Finding]) -> String {
    let mut s = format!("{{\n  \"target\": \"{}\",\n  \"bundles\": [{}],\n  \"findings\": [",
        json_escape(target),
        bundles.iter().map(|b| format!("\"{}\"", json_escape(b))).collect::<Vec<_>>().join(", "));
    for (i, f) in findings.iter().enumerate() {
        if i > 0 { s.push(','); }
        s += &format!("\n    {{\"type\": \"{}\", \"severity\": \"{}\", \"bundle\": \"{}\", \"confidence\": \"{}\", \"evidence\": \"{}\", \"redacted\": \"{}\", \"line\": {}}}",
            f.kind, f.severity, json_escape(&f.bundle), f.confidence, json_escape(&f.evidence), json_escape(&f.redacted), f.line);
    }
    s += if findings.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" };
    s
}
