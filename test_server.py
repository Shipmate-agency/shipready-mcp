#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC tests for shipready-mcp/server.py."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SERVER = Path(__file__).resolve().parent / "server.py"
sys.path.insert(0, str(SERVER.parent))
import server  # noqa: E402


def scan_ids(files: dict[str, str]) -> list[tuple[str, str]]:
    """Write files into a temp repo and return (rule_id, file) for each standalone finding."""
    with tempfile.TemporaryDirectory() as td:
        for rel, text in files.items():
            p = Path(td) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return [(f["rule_id"], f["file"]) for f in server._fallback_scan(Path(td))]


class TestDetection(unittest.TestCase):
    def test_public_env_secret_with_suffix(self) -> None:
        ids = scan_ids({".env.example": "NEXT_PUBLIC_STRIPE_SECRET_KEY=\nVITE_SUPABASE_SERVICE_ROLE_KEY=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\n"})
        self.assertEqual(ids.count(("SR-SEC-001", ".env.example")), 2)

    def test_gitignore_is_parsed_per_line(self) -> None:
        key = "sk" + "_live_" + "1234567890abcdef1234"
        # ".env.example" in .gitignore does not ignore .env
        self.assertIn(("SR-SEC-003", ".env"), scan_ids({".env": "A=1\n", ".gitignore": ".env.example\n"}))
        ignored = scan_ids({".env": f"STRIPE_SECRET_KEY={key}\n", ".env.local": f"STRIPE_SECRET_KEY={key}\n",
                            ".gitignore": "/.env\n.env*.local\n"})
        self.assertEqual(ignored, [])
        committed = scan_ids({".env.production": f"STRIPE_SECRET_KEY={key}\n", ".gitignore": ".env\n"})
        self.assertEqual(committed, [("SR-SEC-002", ".env.production")])

    def test_rls_matched_per_table_across_migrations(self) -> None:
        ids = scan_ids({
            "m/001.sql": "create table public.profiles (id uuid);\nalter table public.profiles enable row level security;\n"
                         "create table public.posts (id uuid);\ncreate table \"public\".\"orders\" (id uuid);\n",
            "m/002.sql": "alter table if exists \"public\".\"orders\" enable row level security;\n",
        })
        self.assertEqual(ids, [("SR-SUPA-001", "m/001.sql")])  # only posts

    def test_write_policy_allow_all_per_statement(self) -> None:
        sql = (
            "create table t (id uuid);\nalter table t enable row level security;\n"
            'create policy "own update" on t for update using (auth.uid() = id);\n'  # line 3: fine
            'create policy "public read" on t for select using (true);\n'           # line 4: fine (read)
            'create policy "implicit all" on t using (true);\n'                     # line 5: FOR ALL by default
            'create policy "open insert" on t for insert with check (true);\n'     # line 6
            'create policy "svc" on t for all to service_role using (true);\n'      # line 7: fine (bypasses RLS anyway)
            'create policy "svc+anon" on t for all to service_role, anon using (true);\n'  # line 8
        )
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.sql").write_text(sql, encoding="utf-8")
            lines = [f["line"] for f in server._fallback_scan(Path(td)) if f["rule_id"] == "SR-SUPA-002"]
        self.assertEqual(lines, [5, 6, 8])

    def test_service_role_key_by_jwt_payload(self) -> None:
        def jwt(role: str) -> str:
            b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
            return b({"alg": "HS256"}) + "." + b({"iss": "supabase", "role": role}) + ".c2lnbmF0dXJl"
        ids = scan_ids({
            "lib/admin.ts": f"export const admin = createClient(url, '{jwt('service_role')}')\n",
            "lib/anon.ts": f"export const sb = createClient(url, '{jwt('anon')}')\n",
            "lib/server.ts": "// service_role key, server only\nexport const a = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!)\n",
            "lib/new.ts": "const k = '" + "sb" + "_secret_" + "abcdefghijklmnopqrstuvwxyz012345';\n",
        })
        self.assertEqual(sorted(ids), [("SR-SUPA-003", "lib/admin.ts"), ("SR-SUPA-003", "lib/new.ts")])

    def test_symlinks_are_not_followed_and_values_not_echoed(self) -> None:
        key = "sk" + "_live_" + "1234567890abcdef1234"
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as repo:
            (Path(outside) / "x.sql").write_text("create table leak (id int);\n", encoding="utf-8")
            (Path(repo) / "linkdir").symlink_to(outside)
            (Path(repo) / "link.sql").symlink_to(Path(outside) / "x.sql")
            self.assertEqual(server._fallback_scan(Path(repo)), [])
            (Path(repo) / "k.ts").write_text(f"const k = '{key}';\n", encoding="utf-8")
            out = json.dumps(server.scan_repo(repo))
            self.assertIn("SR-SEC-002", out)
            self.assertNotIn(key, out)

    def test_hardcoded_key_formats(self) -> None:
        keys = [
            "rk" + "_live_" + "51Habcdefghijklmnopqrstuvwx",
            "github" + "_pat_" + "11ABCDEFG0123456789_" + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS",
            "sk" + "-ant-api03-" + "abcdefghijklmnopqrstuvwxyz0123456789",
        ]
        src = "".join(f"const k{i} = '{k}';\n" for i, k in enumerate(keys))
        self.assertEqual(scan_ids({"lib/keys.ts": src}).count(("SR-SEC-002", "lib/keys.ts")), 3)
        self.assertEqual(scan_ids({"lib/keys.ts": "const pk = 'pk_live_51Habcdefghijklmnopqrstuvwx';\n"}), [])

    def test_unsigned_webhook_without_stripe_import(self) -> None:
        body = 'export async function POST(req) { const e = await req.json(); if (e.type === "checkout.session.completed") upgrade(); }\n'
        self.assertIn(("SR-PAY-001", "app/api/webhooks/route.ts"), scan_ids({"app/api/webhooks/route.ts": body}))
        signed = "const e = stripe.webhooks.constructEvent(await req.text(), sig, secret)\n"
        self.assertEqual(scan_ids({"app/api/stripe/webhook/route.ts": signed}), [])


class TestLaunchLegal(unittest.TestCase):
    def audit(self, files, brand=""):
        with tempfile.TemporaryDirectory() as repo:
            for name, source in files.items():
                file = Path(repo) / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(source, encoding="utf-8")
            result = server.handle_request({"id": 1, "method": "tools/call", "params": {
                "name": "launch_legal_audit", "arguments": {"path": repo, "app_name": brand}}})["result"]
            self.assertNotIn("isError", result, result)
            return json.loads(result["content"][0]["text"])

    def test_stack_and_actionable_evidence(self):
        deps = ["posthog-js", "mixpanel-browser", "@sentry/browser", "@intercom/messenger-js-sdk", "@supabase/supabase-js",
                "firebase", "@clerk/nextjs", "auth0", "@prisma/client", "drizzle-orm", "stripe", "@paddle/paddle-js",
                "@lemonsqueezy/lemonsqueezy.js", "react-native-purchases", "openai", "@anthropic-ai/sdk",
                "@google/generative-ai", "replicate", "ai"]
        report = self.audit({
            "package.json": json.dumps({"dependencies": dict.fromkeys(deps, "1.0")}),
            "package-lock.json": json.dumps({"packages": {"node_modules/foo": {"license": "GPL-3.0-only OR MIT"}}}),
            "src/pages/index.astro": "gtag('config'); https://googletagmanager.com/gtm.js; fbq('init'); ttq.load(); "
                                     "static.hotjar.com clarity.ms fonts.gstatic.com 100% guaranteed. SOC 2 certified.",
            "schema.prisma": "model User { email String phone String address String dob DateTime ssn String }",
            "db.sql": "create table accounts (id uuid);", "public/fonts/test.woff2": "",
        }, "Acme")
        self.assertEqual(report["detected_stack"], {
            "analytics": sorted(["Google Analytics", "Google Tag Manager", "Mixpanel", "PostHog", "Meta Pixel",
                                 "Hotjar", "Microsoft Clarity", "TikTok Pixel", "Sentry", "Intercom"]),
            "auth_db": sorted(["Supabase", "Firebase", "Clerk", "Auth0", "Prisma", "Drizzle"]),
            "payments": sorted(["Stripe", "Paddle", "Lemon Squeezy", "RevenueCat"]),
            "ai_providers": sorted(["Vercel AI SDK", "OpenAI", "Anthropic", "Google GenAI", "Replicate"])})
        self.assertEqual(report["pii_fields"], ["address", "dob", "email", "phone", "ssn"])
        ids = {f["id"] for f in report["agent_fixable"]}
        self.assertTrue({"missing-privacy", "missing-terms", "missing-refunds", "delete-account", "billing-portal",
                         "consent", "remote-font", "claim", "security", "copyleft", "notices", "license", "disclosures"} <= ids)
        self.assertIn("node_modules/foo", next(f["evidence"] for f in report["agent_fixable"] if f["id"] == "copyleft"))
        self.assertEqual(report["asset_folders"], ["public/fonts"])
        self.assertIn("Acme", report["manual_legal"][0])
        self.assertIn("https://tmsearch.uspto.gov/", report["manual_legal"][0])
        for text in ("$950", "$2,950", "https://shipmate.agency/lockdown", "https://shipmate.agency/check?intent=launch"):
            self.assertIn(text, " ".join(report["human_verification"]))
        self.assertIn("no guarantee of compliance", report["disclaimer"])

    def test_clean_and_gated_repos(self):
        clean = {"app/(legal)/privacy/page.tsx": "Privacy", "docs/terms-of-service.md": "Terms",
                 "routes/refund-policy/+page.svelte": "Refunds", "LICENSE": "MIT", "THIRD_PARTY_NOTICES.md": "Notices",
                 "tests/mock.ts": "gtag('config');", "node_modules/noise/a.ts": "stripe", "README.md": "PostHog"}
        self.assertEqual(self.audit(clean)["agent_fixable"], [])
        gated = self.audit({**clean, "lib/services.ts": "import 'stripe'; import 'posthog-js'; import '@clerk/nextjs'; "
                                                         "gtag('consent', 'default'); auth.admin.deleteUser(id); stripe.billingPortal.sessions.create();"})
        self.assertEqual([f["id"] for f in gated["agent_fixable"]], ["disclosures"])

    def test_manifests_and_invalid_inputs(self):
        report = self.audit({"pyproject.toml": '[project]\nlicense = "AGPL-3.0"\ndependencies = ["openai>=1"]',
                             "Cargo.toml": '[package]\nlicense = "LGPL-3.0-or-later"\n',
                             "package.json": "[oops", "package-lock.json": '{"dependencies":{"pkg":{"license":"SSPL-1.0"}}}'})
        self.assertEqual(len([f for f in report["agent_fixable"] if f["id"] == "copyleft"]), 3)
        self.assertEqual(report["skipped_files"], ["package.json"])
        self.assertEqual(report["detected_stack"]["ai_providers"], ["OpenAI"])
        for args in ({"path": ""}, {"path": "x/nonexistent"}, {"path": ".", "app_name": 3}):
            res = server.handle_request({"id": 1, "method": "tools/call", "params": {"name": "launch_legal_audit", "arguments": args}})
            self.assertTrue(res["result"]["isError"])

    def test_python310_manifest_reader(self):
        from unittest.mock import patch
        with patch.object(server, "tomllib", None):
            report = self.audit({"pyproject.toml": '[project]\ndescription = "A Stripe migration guide"\n'
                                 'license = {text = "GPLv3"}\ndependencies = [\n "openai>=1",\n]\n'})
        self.assertEqual(report["detected_stack"]["ai_providers"], ["OpenAI"])
        self.assertEqual(report["detected_stack"]["payments"], [])
        self.assertIn("copyleft", [f["id"] for f in report["agent_fixable"]])

    def test_symlinks_outside_repo_are_ignored(self):
        with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as external:
            vendor = Path(external) / "tracking.ts"
            vendor.write_text("import 'posthog-js'")
            (Path(repo) / "tracking.ts").symlink_to(vendor)
            self.assertEqual(server.launch_legal_audit(repo)["detected_stack"]["analytics"], [])

    def test_bounds_apply_before_security_and_manifest_scans(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.ts").write_bytes(b"\xff posthog.init()")
            (root / "binary.py").write_bytes(b"\0import stripe")
            (root / "large.ts").write_bytes(b"x" * 512_001)
            if hasattr(os, "mkfifo"):
                os.mkfifo(root / "pipe.ts")
            with patch.object(server, "_load_shipready_module", side_effect=AssertionError):
                report = server.launch_legal_audit(td)
            self.assertEqual(report["skipped_files"], ["bad.ts", "binary.py", "large.ts"])
            self.assertFalse(any(report["detected_stack"].values()))
            for limit in ("MAX_BYTES", "MAX_ENTRIES"):
                with patch.object(server, limit, 1), self.assertRaisesRegex(ValueError, "scan"):
                    server.launch_legal_audit(td)

    def test_linked_root_and_parent_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "target/subdir").mkdir(parents=True)
            (root / "alias").symlink_to(root / "target", target_is_directory=True)
            for path in (root / "alias", root / "alias/subdir"):
                with self.assertRaises(OSError):
                    server.launch_legal_audit(str(path))

    def test_cancel_return_url_and_vendor_prose_are_not_integrations(self):
        report = self.audit({"src/page.tsx": "We replicate the pattern and paint a stripe. "
                             "The checkout uses cancel_url: '/cancel'.",
                             "package.json": '{"optionalDependencies":{"stripe":"*"}}'})
        self.assertEqual(report["detected_stack"]["ai_providers"], [])
        self.assertEqual(report["stack_evidence"]["payments"], {"Stripe": "package.json"})
        self.assertIn("billing-portal", [f["id"] for f in report["agent_fixable"]])
        report = self.audit({"app.py": "import stripe\nstripe.Subscription.cancel(id)\n"
                             "from clerk_backend_api import Clerk\ndeleteAccount()"})
        self.assertFalse({"billing-portal", "delete-account"} & {f["id"] for f in report["agent_fixable"]})

    def test_document_and_link_are_distinct(self):
        report = self.audit({"docs/privacy.md": "Privacy terms", "lib/terms.ts": "export const version = 3;", "src/nav.tsx":
                             '<a href="/legal/privacy-policy">Privacy</a><Link to="/terms">Terms</Link>'})
        self.assertEqual(report["detected_policies"], ["privacy"])
        self.assertEqual(report["policy_link_signals"], ["privacy", "terms"])
        self.assertIn("missing-terms", [f["id"] for f in report["agent_fixable"]])

    def test_license_and_brand_evidence_is_bounded(self):
        for name in ("X" * 101, "hello\nworld"):
            with self.assertRaises(ValueError):
                server.launch_legal_audit(".", name)
        from unittest.mock import patch
        for reader in (server.tomllib, None):
            with patch.object(server, "tomllib", reader):
                report = self.audit({"pyproject.toml": '[project]\nclassifiers = ["License :: OSI Approved :: GNU Affero General Public License v3"]',
                                     "Cargo.toml": '[dependencies]\nclient = {package="openai",version="1"}',
                                     "package.json": json.dumps({"licenses":[{"type":"AGPL-3.0-only " + "x" * 4096}]})})
            licenses = [f["evidence"] for f in report["agent_fixable"] if f["id"] == "copyleft"]
            self.assertEqual(len(licenses), 2)
            self.assertTrue(all(len(value) < 200 for value in licenses))
            self.assertEqual(report["detected_stack"]["ai_providers"], ["OpenAI"])


class TestShipReadyMCP(unittest.TestCase):
    def _rpc(self, proc: subprocess.Popen[bytes], payload: dict) -> dict:
        assert proc.stdin and proc.stdout
        proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        proc.stdin.flush()
        line = proc.stdout.readline()
        self.assertTrue(line, "Expected response line from MCP server")
        return json.loads(line.decode("utf-8"))

    def test_stdio_initialize_list_and_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "schema.sql").write_text("CREATE TABLE public.invoices (id uuid, user_id uuid);\n", encoding="utf-8")
            (root / ".env").write_text("NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_1234567890abcdef1234\n", encoding="utf-8")
            (root / "stripe-webhook.ts").write_text(
                'export async function POST(req) { const e = await req.json(); if (e.type === "checkout.session.completed") upgrade(); }\n',
                encoding="utf-8",
            )

            proc = subprocess.Popen(
                [sys.executable, str(SERVER)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                init = self._rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertEqual(init["result"]["serverInfo"]["name"], "shipready-mcp")

                tools = self._rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                names = {t["name"] for t in tools["result"]["tools"]}
                self.assertEqual(names, {"shipready_scan_repo", "shipready_list_rules", "launch_legal_audit"})

                launch = self._rpc(proc, {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                          "params": {"name": "launch_legal_audit", "arguments": {"path": str(root)}}})
                self.assertIn("not legal advice", json.loads(launch["result"]["content"][0]["text"])["disclaimer"].lower())

                rules_res = self._rpc(proc, {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "shipready_list_rules", "arguments": {}},
                })
                rules_data = json.loads(rules_res["result"]["content"][0]["text"])
                self.assertEqual(rules_data["count"], 14)

                scan_res = self._rpc(proc, {
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "shipready_scan_repo", "arguments": {"path": str(root)}},
                })
                scan_data = json.loads(scan_res["result"]["content"][0]["text"])
                ids = {f["rule_id"] for f in scan_data["findings"]}
                self.assertNotIn("", ids)
                self.assertIn("SR-SUPA-001", ids)
                self.assertIn("SR-SEC-001", ids)
                self.assertIn("SR-PAY-001", ids)
                self.assertIn("shipmate.agency/lockdown", scan_data["next_step"])
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream:
                        stream.close()
                proc.terminate()
                proc.wait(timeout=5)

    def test_scan_works_from_shallow_install_path(self) -> None:
        # Server used to index Path(__file__).parents[4] and raise IndexError near /.
        with tempfile.TemporaryDirectory(dir="/tmp") as inst, tempfile.TemporaryDirectory() as repo:
            server = Path(inst) / "server.py"
            server.write_bytes(SERVER.read_bytes())
            req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "shipready_scan_repo", "arguments": {"path": repo}}}
            out = subprocess.run([sys.executable, str(server)], input=json.dumps(req) + "\n",
                                 capture_output=True, text=True, timeout=10)
            result = json.loads(out.stdout)["result"]
            self.assertNotIn("isError", result)

    def test_protocol_version_negotiation(self) -> None:
        def negotiated(version: str | None) -> str:
            params = {} if version is None else {"protocolVersion": version}
            out = subprocess.run(
                [sys.executable, str(SERVER)],
                input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}) + "\n",
                capture_output=True, text=True, timeout=10,
            )
            return json.loads(out.stdout)["result"]["protocolVersion"]

        self.assertEqual(negotiated("2024-11-05"), "2024-11-05")
        self.assertEqual(negotiated("2025-06-18"), "2025-06-18")
        self.assertEqual(negotiated("2025-11-25"), "2025-11-25")
        self.assertEqual(negotiated("1999-01-01"), "2025-11-25")
        self.assertEqual(negotiated(None), "2025-11-25")

    def test_protocol_errors_keep_server_alive(self) -> None:
        lines = [
            "{not json",
            "[1, 2]",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "shipready_scan_repo", "arguments": "x"}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "foo/bar"}),
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": [1]}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
        ]
        out = subprocess.run(
            [sys.executable, str(SERVER)], input="\n".join(lines) + "\n",
            capture_output=True, text=True, timeout=10,
        )
        resp = [json.loads(l) for l in out.stdout.splitlines()]
        self.assertEqual([r.get("error", {}).get("code") for r in resp], [-32700, -32600, None, -32602, None, -32601, -32603, None])
        self.assertEqual(resp[2]["result"], {})
        self.assertTrue(resp[4]["result"]["isError"])
        self.assertIn("tools", resp[7]["result"])
        self.assertEqual(out.stderr, "")


if __name__ == "__main__":
    unittest.main()
