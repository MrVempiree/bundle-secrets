# bundle-secrets

Find hardcoded API secrets in shipped JavaScript bundles — and prove which ones the app actually uses. Single binary, zero dependencies.

Rust security tool by Lavish Gangwar (Cybersecurity Researcher).

## Features

- Fetches a target URL and discovers shipped JS: `<script src>`, `modulepreload`/`preload as=script`, inline scripts, code-split `import` chunks, and source-map `sourcesContent`
- 12 secret types: AWS access key, GCP/Firebase key, Stripe, GitHub, Slack, SendGrid, JWT, PEM private key, Cloudinary secret, Bearer token, generic high-entropy secret assignment
- Confidence: **CONFIRMED-IN-USE** when the secret's variable is passed to a sink (signing call, `Authorization` header, fetch/axios, SDK init) in the same bundle, else **CANDIDATE**
- Secrets always redacted (prefix + masked tail); full value never printed — including other secrets sitting on an evidence line and values cut by the 160-char evidence truncation
- Human report or `--json`; exit codes `0` clean, `1` findings, `2` error
- Local file mode for offline bundle analysis
- HTTPS fetching uses `curl` when available (zero-dependency binary ships no TLS); plain HTTP works natively

## Usage

```
bundle-secrets <url|file> [--json] [--timeout SECONDS] [--max-bundles N]
```

## Demo (illustrative)

```
$ bundle-secrets http://127.0.0.1:33313/index.html
bundle-secrets 0.1.0 — http://127.0.0.1:33313/index.html

Bundles scanned: 1
Findings: 1

[High] cloudinary-api-secret — CONFIRMED-IN-USE
  bundle: http://127.0.0.1:33313/app.js (line 3)
  secret: aB3d**************************************
  evidence: return cloudinary.utils.api_sign_request(params, CLOUDINARY_API_SECRET);
```

*Illustrative output with a planted demo secret; no real credential.*

## Build & test

```
cargo build --release
cargo test
```

## Authorised use only

Only scan sites you own or have explicit permission / in-scope bug-bounty authorisation to test. A found secret is never used to call an API; verification is static analysis of the same bundle.

## License

MIT — Copyright (c) 2026 Lavish Gangwar.
