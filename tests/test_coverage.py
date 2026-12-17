"""Coverage tests: preloads, .mjs/.cjs, inline scripts, imported
chunks and source maps.

No network calls to real third-party sites: end-to-end tests serve an
in-memory fixture with python's own http.server on 127.0.0.1. Secret
values below are assembled from fragments and are not real credentials.
"""

import base64
import functools
import http.server
import json
import os
import socketserver
import sys
import threading
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bundle_secrets.scanner import (  # noqa: E402
    decode_inline_source_map,
    discover_chunk_imports,
    discover_scripts,
    discover_source_map_url,
    extract_inline_scripts,
    extract_source_map_texts,
    scan_url,
    source_map_reference,
)

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_KEY_2 = "AKIA" + "ZZZZZZZZZZZZZZZZ"
STRIPE_KEY = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GH_TOKEN = "ghp_" + "abcdefghij1234567890abcdefghij1234"
SLACK_TOKEN = "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv"


class DictHandler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        body = self.routes.get(urllib.parse.urlparse(self.path).path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class LocalSite:
    def __init__(self, routes):
        self.routes = routes

    def __enter__(self):
        handler = type("H", (DictHandler,), {"routes": self.routes})
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.port}/index.html"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestDiscoveryCoverage(unittest.TestCase):
    def test_mjs_cjs_and_query_string_bundles_discovered(self):
        html = (
            '<script type="module" src="/app.mjs"></script>'
            '<script src="legacy.cjs?v=3"></script>'
            '<script src="/data.json"></script>'
        )
        self.assertEqual(
            discover_scripts(html, "http://127.0.0.1:8000/page/"),
            ["http://127.0.0.1:8000/app.mjs", "http://127.0.0.1:8000/page/legacy.cjs?v=3"],
        )

    def test_modulepreload_and_preload_script_links_discovered(self):
        html = (
            '<link rel="modulepreload" href="/chunk-a.js">'
            '<link rel="preload" as="script" href="/chunk-b.js">'
            '<link rel="preload" as="style" href="/style.css">'
            '<link rel="stylesheet" href="/other.js">'
            '<script src="/chunk-a.js"></script>'
        )
        self.assertEqual(
            discover_scripts(html, "http://127.0.0.1:8000/"),
            ["http://127.0.0.1:8000/chunk-a.js", "http://127.0.0.1:8000/chunk-b.js"],
        )

    def test_inline_scripts_extracted_json_blocks_skipped(self):
        html = (
            '<script>window.__CONFIG__ = {a: 1};</script>'
            '<script type="application/json">{"not": "js"}</script>'
            '<script type="application/ld+json">{"@type": "Thing"}</script>'
            '<script src="/app.js">ignored()</script>'
            '<script type="module">import "./x.js";</script>'
            "<script>   </script>"
        )
        self.assertEqual(
            extract_inline_scripts(html),
            ["window.__CONFIG__ = {a: 1};", 'import "./x.js";'],
        )

    def test_chunk_imports_relative_and_root(self):
        js = (
            'import { a } from "./a.js";\n'
            'import "./side-effect.mjs";\n'
            'export { b } from "../shared/b.js";\n'
            'const lazy = () => import("/lazy/chunk.js?v=2");\n'
            'import("./a.js");\n'
        )
        self.assertEqual(
            discover_chunk_imports(js, "http://127.0.0.1:8000/static/app.js"),
            [
                "http://127.0.0.1:8000/static/a.js",
                "http://127.0.0.1:8000/static/side-effect.mjs",
                "http://127.0.0.1:8000/shared/b.js",
                "http://127.0.0.1:8000/lazy/chunk.js?v=2",
            ],
        )

    def test_chunk_imports_ignore_bare_and_non_js(self):
        js = (
            'import React from "react";\n'
            'import "./styles.css";\n'
            'import data from "./data.json";\n'
            'const x = import(someVariable);\n'
        )
        self.assertEqual(discover_chunk_imports(js, "http://127.0.0.1/app.js"), [])


class TestSourceMaps(unittest.TestCase):
    def test_source_map_reference_last_wins_and_resolves(self):
        js = "code();\n//# sourceMappingURL=old.js.map\nmore();\n//# sourceMappingURL=app.js.map\n"
        self.assertEqual(source_map_reference(js), "app.js.map")
        self.assertEqual(
            discover_source_map_url(js, "http://127.0.0.1/static/app.js"),
            "http://127.0.0.1/static/app.js.map",
        )
        self.assertIsNone(source_map_reference("code();"))

    def test_block_comment_source_map_reference(self):
        js = "code();\n/*# sourceMappingURL=app.css.map */"
        self.assertEqual(source_map_reference(js), "app.css.map")

    def test_decode_inline_source_map_base64_and_plain(self):
        payload = json.dumps({"version": 3, "sources": [], "sourcesContent": []})
        b64 = base64.b64encode(payload.encode()).decode()
        self.assertEqual(
            decode_inline_source_map(f"data:application/json;base64,{b64}"), payload
        )
        self.assertEqual(
            decode_inline_source_map(
                "data:application/json," + urllib.parse.quote(payload)
            ),
            payload,
        )
        self.assertIsNone(decode_inline_source_map("https://example.invalid/x.map"))
        self.assertIsNone(decode_inline_source_map("data:application/json;base64,"))

    def test_extract_source_map_texts_pairs_sources(self):
        map_text = json.dumps({
            "version": 3,
            "sources": ["webpack://src/config.js", "webpack://src/empty.js"],
            "sourcesContent": ["const a = 1;", None],
        })
        self.assertEqual(
            extract_source_map_texts(map_text),
            [("webpack://src/config.js", "const a = 1;")],
        )

    def test_extract_source_map_texts_invalid_and_missing_content(self):
        self.assertEqual(extract_source_map_texts("not json"), [])
        self.assertEqual(
            extract_source_map_texts(json.dumps({"sources": ["a.js"]})), []
        )
        self.assertEqual(extract_source_map_texts(json.dumps([1, 2])), [])

    def test_extract_source_map_texts_index_map_sections(self):
        map_text = json.dumps({
            "version": 3,
            "sections": [
                {"offset": {"line": 0, "column": 0},
                 "map": {"sources": ["a.js"], "sourcesContent": ["const a = 1;"]}},
                {"offset": {"line": 10, "column": 0},
                 "map": {"sources": ["b.js"], "sourcesContent": ["const b = 2;"]}},
            ],
        })
        self.assertEqual(
            extract_source_map_texts(map_text),
            [("a.js", "const a = 1;"), ("b.js", "const b = 2;")],
        )


class TestScanCoverageEndToEnd(unittest.TestCase):
    def test_scan_reaches_preload_chunk_inline_and_source_map(self):
        source_map = json.dumps({
            "version": 3,
            "sources": ["webpack://src/config.js"],
            "sourcesContent": [f'const awsKey = "{AWS_KEY}";\n'],
        })
        routes = {
            "/index.html": (
                '<link rel="modulepreload" href="/pre.mjs">'
                f'<script>window.__CONFIG__ = {{stripe: "{STRIPE_KEY}"}};</script>'
                '<script src="/app.js"></script>'
            ),
            "/app.js": 'const lazy = () => import("./chunk.js");\n//# sourceMappingURL=app.js.map\n',
            "/app.js.map": source_map,
            "/chunk.js": f'const gh = "{GH_TOKEN}";\n',
            "/pre.mjs": f'const slack = "{SLACK_TOKEN}";\n',
        }
        with LocalSite(routes) as url:
            result = scan_url(url, timeout=5)
        types = {f.type for f in result.findings}
        self.assertEqual(
            types,
            {"stripe-secret-key", "github-token", "slack-token", "aws-access-key-id"},
        )
        joined = " ".join(result.bundles)
        self.assertIn("/chunk.js", joined)
        self.assertIn("/pre.mjs", joined)
        self.assertIn("/app.js.map", joined)
        self.assertIn("#inline-script-1", joined)
        aws = [f for f in result.findings if f.type == "aws-access-key-id"]
        self.assertEqual(len(aws), 1)
        self.assertIn("webpack://src/config.js", aws[0].bundle)

    def test_source_map_duplicate_of_bundle_secret_not_rereported(self):
        source_map = json.dumps({
            "version": 3,
            "sources": ["src/config.js"],
            "sourcesContent": [f'const awsKey = "{AWS_KEY}";\n'],
        })
        routes = {
            "/index.html": '<script src="/app.js"></script>',
            "/app.js": f'const k = "{AWS_KEY}";\n//# sourceMappingURL=app.js.map\n',
            "/app.js.map": source_map,
        }
        with LocalSite(routes) as url:
            result = scan_url(url, timeout=5)
        aws = [f for f in result.findings if f.type == "aws-access-key-id"]
        self.assertEqual(len(aws), 1)
        self.assertTrue(aws[0].bundle.endswith("/app.js"))

    def test_inline_data_uri_source_map_scanned_and_missing_map_ok(self):
        source_map = json.dumps({
            "version": 3,
            "sources": ["src/keys.js"],
            "sourcesContent": [f'const k = "{AWS_KEY_2}";\n'],
        })
        b64 = base64.b64encode(source_map.encode()).decode()
        routes = {
            "/index.html": '<script src="/app.js"></script><script src="/gone.js"></script>',
            "/app.js": f"code();\n//# sourceMappingURL=data:application/json;base64,{b64}\n",
            "/gone.js": "code();\n//# sourceMappingURL=missing.js.map\n",
        }
        with LocalSite(routes) as url:
            result = scan_url(url, timeout=5)
        aws = [f for f in result.findings if f.type == "aws-access-key-id"]
        self.assertEqual(len(aws), 1)
        self.assertIn("(inline source map)", aws[0].bundle)


if __name__ == "__main__":
    unittest.main()
