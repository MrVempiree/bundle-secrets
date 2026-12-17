# bundle-secrets

[![CI](https://github.com/MrVempiree/bundle-secrets/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/bundle-secrets/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

Find hardcoded API secrets in shipped JavaScript bundles — and prove which ones the app actually uses.

Most secret scanners grep source code and report every secret-shaped string they find, including dead strings nobody ever calls. `bundle-secrets` does something different: give it a live URL, it fetches the page, downloads the JavaScript bundles the site actually ships, extracts secret-shaped strings — and then checks whether the app's own code passes each secret to an SDK call, a signing function, or an `Authorization` header. A secret that is really used is reported as **CONFIRMED-IN-USE**; one that merely sits in a bundle is a **CANDIDATE**. That distinction is what makes a report worth sending to a vendor instead of noise.

## Why this exists

This tool is motivated by a real finding by the author, Lavish Gangwar: a Cloudinary API secret hard-coded in a public JavaScript bundle, reported to BillQ in December 2026 (CVSS 8.6). The secret was not in a leaked repo or a config file — it was sitting in the bundle every visitor's browser downloads, and the bundle's own code passed it to a signing call. That is exactly the class of bug `bundle-secrets` is built to catch automatically.

## How it differs from related tools

- **fang-sast** scans source code statically. `bundle-secrets` fetches the **live, shipped bundles** from a URL — what the site actually serves to browsers right now, including secrets introduced at build/deploy time that never appear in the repo.
- **cors-hunter** is CORS-only. `bundle-secrets` is secret-focused: AWS keys, Cloudinary API secrets, GCP/Firebase keys, Stripe keys, GitHub and Slack tokens, JWTs, SendGrid keys, private keys, Bearer tokens, and generic high-entropy secret assignments.
- Unlike a plain regex scanner, findings carry **confidence**: `CONFIRMED-IN-USE` (the value's variable is passed to a sink in the same bundle) vs `CANDIDATE` (present, no in-code usage seen).

## Features

- Fetches a target URL and discovers the JavaScript it actually ships: `<script src>` and `modulepreload`/`preload as=script` links (`.js`/`.mjs`/`.cjs`), code-split chunks those bundles `import`, inline `<script>` config blocks, and each bundle's source map — scanning the pre-minification original sources embedded in `sourcesContent`, where removed secrets often still live
- Pattern library with 12 secret types (see below)
- Usage verification: same-bundle sink analysis (SDK init, signing functions, `Authorization` header construction, `fetch`/`axios`, crypto)
- Confidence scoring: `CONFIRMED-IN-USE` vs `CANDIDATE`
- Secrets are **redacted in all output** — prefix + masked tail only; the full value is never printed
- Human report and machine-readable JSON (`--json`)
- Exit codes: `0` clean, `1` findings, `2` error
- Python 3.11+, standard library only — no dependencies to install

### Secret types detected

| Type | Severity |
| --- | --- |
| AWS access key ID (`AKIA…`) | High |
| AWS secret access key | High |
| GCP / Firebase API key (`AIza…`) | High |
| Stripe secret / restricted key (`sk_live_…`) | High |
| GitHub token (`ghp_…`, `github_pat_…`) | High |
| Slack token (`xoxb-…`) | High |
| JWT (`eyJ…`) | Medium |
| SendGrid API key (`SG.…`) | High |
| PEM private key | Critical |
| Cloudinary API secret | High |
| Generic high-entropy secret assignment | Medium |
| Bearer token in an `Authorization` header | High |

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/MrVempiree/bundle-secrets.git
cd bundle-secrets
# No dependencies — standard library only.
```

## Usage

```bash
python -m bundle_secrets <url> [--json] [--timeout SECONDS] [--max-bundles N]
```

### Example — a page whose bundle uses a Cloudinary secret to sign uploads

Real output from a run against the local demo fixture in `tests/fixtures/` (a page whose `app.js` passes a Cloudinary-style API secret to `api_sign_request`):

```bash
$ python -m bundle_secrets http://127.0.0.1:33313/index.html --timeout 5
bundle-secrets 0.1.0 — http://127.0.0.1:33313/index.html
Bundles scanned: 1
Findings: 1

[High] cloudinary-api-secret — CONFIRMED-IN-USE
  bundle: http://127.0.0.1:33313/app.js (line 3)
  secret: aB3d**************************************
  evidence: return cloudinary.utils.api_sign_request(params, CLOUDINARY_API_SECRET);
```

Exit code: `1` (findings). Note the secret itself is never shown — only the `aB3d` prefix and a masked tail.

### Example — JSON output

```bash
$ python -m bundle_secrets http://127.0.0.1:33313/index.html --json --timeout 5
{
  "target": "http://127.0.0.1:33313/index.html",
  "bundles": [
    "http://127.0.0.1:33313/app.js"
  ],
  "findings": [
    {
      "type": "cloudinary-api-secret",
      "severity": "High",
      "bundle": "http://127.0.0.1:33313/app.js",
      "confidence": "CONFIRMED-IN-USE",
      "evidence": "return cloudinary.utils.api_sign_request(params, CLOUDINARY_API_SECRET);",
      "redacted": "aB3d**************************************",
      "line": 3
    }
  ]
}
```

### Example — a clean page

```bash
$ python -m bundle_secrets http://127.0.0.1:33313/clean.html --timeout 5
bundle-secrets 0.1.0 — http://127.0.0.1:33313/clean.html
Bundles scanned: 1
Findings: 0

No secrets found in shipped JavaScript bundles.
```

Exit code: `0` (clean). An unreachable target exits `2` with an error on stderr.

## Tests

```bash
python -m unittest discover -s tests -v
```

31 tests, all passing (verified 2026-12-17). Tests use only a local fixture served by Python's own `http.server` in-process — no network calls to real third-party sites. The fixture plants a Cloudinary-style secret that the fixture's own code passes to a signing call (must be `CONFIRMED-IN-USE`) and a decoy random string (must not be flagged at all).

## Scope and limitations

- **Only unauthenticated, public bundles.** The scanner fetches what any visitor's browser can fetch. It does not log in, bypass authentication, or access anything behind auth.
- **No authenticated calls, ever.** A found secret is never used to call an API, log in, or test whether it works. Verification is purely static analysis of the same bundle.
- **Static usage check, not proof of exploitability.** `CONFIRMED-IN-USE` means the app's own code passes the value to a sink — strong evidence the secret is live, not proof that it grants access. Confirm impact responsibly and report through the vendor's disclosure channel.
- **Pattern-based, not exhaustive.** Obfuscated, split, or dynamically constructed secrets can be missed; minified bundles still work, but heavily transformed code may hide usage. False positives are possible for generic assignments — treat `CANDIDATE` findings as leads, not verdicts.
- **Chunk discovery is static.** Imported chunks are found from literal `import`/`export ... from`/`import()` specifiers in fetched bundles (breadth-first, capped by `--max-bundles`); runtime-constructed chunk URLs are missed. Source maps are followed only when the bundle declares `sourceMappingURL` (external or inline `data:` URI).
- **Only use on targets you are authorized to test** (your own sites, or programs with a vulnerability disclosure policy / bug bounty scope that covers this class).

## Keywords

bundle secrets, javascript security, hardcoded secrets, secret scanner, appsec, application security, js bundle scanner, leaked api keys, cloudinary secret, aws keys in javascript, bug bounty tooling, offensive security, web pentesting, secret detection, supply chain security, frontend security.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
