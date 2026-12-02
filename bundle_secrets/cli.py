"""CLI for bundle-secrets.

Exit codes: 0 = clean (no findings), 1 = findings, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import ScanError, scan_url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bundle-secrets",
        description=(
            "Find hardcoded API secrets in shipped JavaScript bundles — "
            "and prove which ones the app actually uses."
        ),
    )
    parser.add_argument("url", help="target page URL to scan")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a human report")
    parser.add_argument("--timeout", type=float, default=10.0, help="fetch timeout in seconds (default: 10)")
    parser.add_argument("--max-bundles", type=int, default=10, help="max JS bundles to download (default: 10)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def human_report(result) -> str:
    lines = [
        f"bundle-secrets {__version__} — {result.target}",
        f"Bundles scanned: {len(result.bundles)}",
        f"Findings: {len(result.findings)}",
        "",
    ]
    if not result.findings:
        lines.append("No secrets found in shipped JavaScript bundles.")
        return "\n".join(lines)
    for finding in result.findings:
        lines.append(
            f"[{finding.severity}] {finding.type} — {finding.confidence}\n"
            f"  bundle: {finding.bundle} (line {finding.line})\n"
            f"  secret: {finding.redacted}\n"
            f"  evidence: {finding.evidence}"
        )
    return "\n".join(lines)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = scan_url(args.url, timeout=args.timeout, max_bundles=args.max_bundles)
    except ScanError as exc:
        print(f"bundle-secrets: error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(human_report(result))
    return 1 if result.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
