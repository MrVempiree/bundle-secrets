use bundle_secrets::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{exit, Command};
use std::time::Duration;

fn fetch(url: &str, timeout: u64) -> Result<String, String> {
    // Prefer curl when present (handles HTTPS); zero-dependency binary itself.
    if let Ok(out) = Command::new("curl")
        .args(["-sL", "--max-time", &timeout.to_string(), "-A", "bundle-secrets/0.1.0", url])
        .output()
    {
        if out.status.success() && !out.stdout.is_empty() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    if url.starts_with("https://") {
        return Err(format!("cannot fetch {} : HTTPS needs curl on PATH (zero-dependency build has no TLS)", url));
    }
    // Plain HTTP via std.
    let after = url.strip_prefix("http://").ok_or("only http(s) URLs or local files")?;
    let (hostport, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    let addr = if hostport.contains(':') { hostport.to_string() } else { format!("{}:80", hostport) };
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {}: {}", addr, e))?;
    stream.set_read_timeout(Some(Duration::from_secs(timeout))).ok();
    let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: bundle-secrets/0.1.0\r\nConnection: close\r\n\r\n", path, hostport);
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let body = raw.splitn(2, "\r\n\r\n").nth(1).unwrap_or("");
    Ok(body.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut json = false;
    let mut timeout: u64 = 10;
    let mut max_bundles: usize = 30;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--timeout" => { i += 1; timeout = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(10); }
            "--max-bundles" => { i += 1; max_bundles = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(30); }
            "-h" | "--help" => {
                println!("bundle-secrets <url|file> [--json] [--timeout SECONDS] [--max-bundles N]\nFind hardcoded secrets in shipped JS bundles. Authorised targets only.");
                return;
            }
            other => target = Some(other.to_string()),
        }
        i += 1;
    }
    let Some(target) = target else {
        eprintln!("usage: bundle-secrets <url|file> [--json] [--timeout SECONDS] [--max-bundles N]");
        exit(2);
    };

    let mut bundles: Vec<String> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();

    if target.starts_with("http://") || target.starts_with("https://") {
        let html = match fetch(&target, timeout) {
            Ok(h) if !h.is_empty() => h,
            Ok(_) => { eprintln!("error: empty response from {}", target); exit(2); }
            Err(e) => { eprintln!("error: {}", e); exit(2); }
        };
        let (urls, inline) = discover_scripts(&html);
        for (n, body) in inline.iter().enumerate() {
            let name = format!("{}#inline-{}", target, n + 1);
            bundles.push(name.clone());
            findings.extend(scan_bundle(&name, body));
        }
        let mut queue: Vec<String> = urls.iter().map(|u| resolve_url(&target, u)).collect();
        let mut visited: Vec<String> = Vec::new();
        while let Some(url) = queue.first().cloned() {
            queue.remove(0);
            if visited.contains(&url) || visited.len() >= max_bundles { continue; }
            visited.push(url.clone());
            let Ok(js) = fetch(&url, timeout) else { continue };
            bundles.push(url.clone());
            findings.extend(scan_bundle(&url, &js));
            for chunk in discover_chunks(&js) {
                queue.push(resolve_url(&url, &chunk));
            }
            if let Some(map) = source_map_url(&js) {
                if !map.starts_with("data:") {
                    let map_url = resolve_url(&url, &map);
                    if let Ok(map_json) = fetch(&map_url, timeout) {
                        for (n, src) in sources_content(&map_json).iter().enumerate() {
                            let name = format!("{}#source-{}", map_url, n + 1);
                            findings.extend(scan_bundle(&name, src));
                        }
                    }
                }
            }
        }
    } else {
        match std::fs::read_to_string(&target) {
            Ok(text) => {
                bundles.push(target.clone());
                findings.extend(scan_bundle(&target, &text));
            }
            Err(e) => { eprintln!("error: {}: {}", target, e); exit(2); }
        }
    }

    if json {
        print!("{}", to_json(&target, &bundles, &findings));
    } else {
        println!("bundle-secrets 0.1.0 — {}", target);
        println!("\nBundles scanned: {}", bundles.len());
        println!("Findings: {}", findings.len());
        for f in &findings {
            println!("\n[{}] {} — {}", f.severity, f.kind, f.confidence);
            println!("  bundle: {} (line {})", f.bundle, f.line);
            println!("  secret: {}", f.redacted);
            println!("  evidence: {}", f.evidence);
        }
        if findings.is_empty() {
            println!("\nNo secrets found in shipped JavaScript bundles.");
        }
    }
    exit(if findings.is_empty() { 0 } else { 1 });
}
