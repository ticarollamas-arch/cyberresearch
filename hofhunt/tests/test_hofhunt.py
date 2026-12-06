import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from hofhunt.apk_deeplink import ArchiveSafetyError, audit_android_target, audit_manifest_xml, safe_parse_xml
from hofhunt.cli import main as cli_main
from hofhunt.js_surface import scan_js_text
from hofhunt.scope_radar import (
    check_target_scope,
    diff_scopes,
    export_scope_files,
    load_catalog,
    normalize_bugcrowd_dump,
    normalize_hackerone_dump,
    parse_scope_file,
    search_programs,
)
from hofhunt.state_matrix import compare_actor_hars
from hofhunt.vrp_reporter import compute_cvss31, estimate_google_vrp, estimate_meta_bounty


class TestHofhuntSuite(unittest.TestCase):
    def test_exclusion_always_wins_over_wildcard(self):
        in_rules = ["*.google.com", "10.20.0.0/16"]
        out_rules = ["support.google.com", "*.blogspot.com"]

        ok = check_target_scope("https://drive.google.com/drive/u/0", in_rules, out_rules)
        self.assertTrue(ok["allowed"])

        blocked = check_target_scope("https://support.google.com/accounts", in_rules, out_rules)
        self.assertFalse(blocked["allowed"])
        self.assertIn("exclusão", blocked["reason"])

        evil_suffix = check_target_scope("https://evil-google.com", in_rules, out_rules)
        self.assertFalse(evil_suffix["allowed"])

        cidr_ok = check_target_scope("10.20.4.15", in_rules, out_rules)
        self.assertTrue(cidr_ok["allowed"])

    def test_hackerone_and_bugcrowd_normalization_and_diff(self):
        bc_raw = [{
            "name": "Acme Cloud",
            "url": "https://bugcrowd.com/engagements/acme",
            "safe_harbor": "full",
            "max_payout": 12000,
            "targets": {
                "in_scope": [{"target": "*.acme.example", "type": "website"}],
                "out_of_scope": [{"target": "blog.acme.example", "name": "Static blog"}],
            },
        }]
        h1_raw = [{
            "handle": "cybercorp",
            "name": "CyberCorp",
            "offers_bounties": True,
            "gold_standard_safe_harbor": True,
            "targets": {
                "in_scope": [{"asset_identifier": "api.cybercorp.example", "asset_type": "API", "eligible_for_bounty": True}],
                "out_of_scope": [],
            },
        }]
        bc_norm = normalize_bugcrowd_dump(bc_raw)
        h1_norm = normalize_hackerone_dump(h1_raw)
        self.assertEqual(len(bc_norm), 1)
        self.assertEqual(len(h1_norm), 1)
        self.assertEqual(bc_norm[0]["platform"], "bugcrowd")
        self.assertEqual(h1_norm[0]["platform"], "hackerone")

        # Testa diff adicionando novo subdomínio in-scope e nova exclusão
        bc_raw_v2 = [{
            "name": "Acme Cloud",
            "url": "https://bugcrowd.com/engagements/acme",
            "safe_harbor": "full",
            "max_payout": 12000,
            "targets": {
                "in_scope": [
                    {"target": "*.acme.example", "type": "website"},
                    {"target": "ai.acme.example", "type": "api"},
                ],
                "out_of_scope": [
                    {"target": "blog.acme.example", "name": "Static blog"},
                    {"target": "status.acme.example", "name": "Status page"},
                ],
            },
        }]
        diff = diff_scopes(bc_norm, normalize_bugcrowd_dump(bc_raw_v2))
        self.assertEqual(len(diff["added_in_scope_assets"]), 1)
        self.assertEqual(diff["added_in_scope_assets"][0]["asset"], "ai.acme.example")
        self.assertEqual(diff["added_out_of_scope_exclusions"][0]["excluded"], "status.acme.example")

    def test_export_scope_compatible_with_cwehunt(self):
        catalog = load_catalog()
        meta = search_programs(catalog, platform="meta_bounty")[0]
        with tempfile.TemporaryDirectory() as tmp:
            paths = export_scope_files(meta, Path(tmp))
            inc, exc = parse_scope_file(Path(paths["cwehunt_scope"]))
            self.assertIn("graph.facebook.com", inc)
            self.assertIn("cdn.fbsbx.com", exc)

    def test_apk_manifest_and_zipslip_defense(self):
        manifest_path = Path(__file__).resolve().parent.parent / "examples" / "AndroidManifest.exemplo.xml"
        res = audit_manifest_xml(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(res["package"], "com.exemplo.mobile")
        ids = {f["id"] for f in res["findings"]}
        self.assertIn("ANDROID-CUSTOM-SCHEME-DEEPLINK", ids)
        self.assertIn("ANDROID-APPLINK-NO-AUTOVERIFY", ids)
        self.assertIn("ANDROID-PROVIDER-EXPOSED", ids)

        # Rejeita XXE / DOCTYPE
        with self.assertRaises(ValueError):
            safe_parse_xml('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bar">]><manifest/>')

        # Rejeita ZipSlip em .apk malicioso
        with tempfile.TemporaryDirectory() as tmp:
            bad_apk = Path(tmp) / "evil.apk"
            with zipfile.ZipFile(bad_apk, "w") as zf:
                zf.writestr("../../etc/passwd", "root:x:0:0")
            with self.assertRaises(ArchiveSafetyError):
                audit_android_target(bad_apk)

    def test_offline_graphql_and_google_rpc_state_diff(self):
        root = Path(__file__).resolve().parent.parent / "examples"
        res = compare_actor_hars(
            owner_har=root / "conta_a.exemplo.har",
            other_har=root / "conta_b.exemplo.har",
            owner_canaries=["conta_a_privada@exemplo.com"],
            allowed_scope_in=["*.exemplo.com"],
            allowed_scope_out=["support.exemplo.com"],
        )
        self.assertGreaterEqual(len(res["findings"]), 1)
        ids = {f["id"] for f in res["findings"]}
        self.assertIn("STATE-CANARY-PRIVACY-LEAK", ids)

        # Testa também Google batchexecute RPC
        with tempfile.TemporaryDirectory() as tmp:
            har_a = Path(tmp) / "g_a.har"
            har_b = Path(tmp) / "g_b.har"
            sample = {
                "log": {
                    "entries": [{
                        "request": {
                            "method": "POST",
                            "url": "https://drive.exemplo.com/_/DriveUi/data/batchexecute?rpcids=Xq91Ab",
                            "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "f.req=doc_secret_1234567890123456"},
                        },
                        "response": {
                            "status": 200,
                            "content": {"text": ")]}'\n{\"doc\":{\"owner\":\"A\",\"secret\":\"CANARY_GOOGLE_99\"}}"},
                        },
                    }]
                }
            }
            har_a.write_text(json.dumps(sample), encoding="utf-8")
            har_b.write_text(json.dumps(sample), encoding="utf-8")
            gres = compare_actor_hars(har_a, har_b, owner_canaries=["CANARY_GOOGLE_99"])
            self.assertTrue(any(f["protocol"] == "google_rpc" for f in gres["findings"]))

    def test_js_surface_discards_strict_origin_false_positives(self):
        js_path = Path(__file__).resolve().parent.parent / "examples" / "bundle.exemplo.js"
        res = scan_js_text(js_path.read_text(encoding="utf-8"), "bundle.exemplo.js")
        self.assertEqual(res["discarded_false_positives"], 1)
        ids = {f["id"] for f in res["findings"]}
        self.assertIn("JS-POSTMESSAGE-WEAK-ORIGIN", ids)
        self.assertIn("JS-POSTMESSAGE-WILDCARD-TARGET", ids)
        self.assertIn("ViewerWorkspaceRoleQuery", res["graphql_operations"])
        self.assertIn("r9K2Lm", res["google_rpcids"])

    def test_cvss31_and_vrp_calculators_and_cli(self):
        cvss = compute_cvss31("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N")
        self.assertEqual(cvss["score"], 7.1)
        self.assertEqual(cvss["severity"], "HIGH")
        self.assertEqual(cvss["bugcrowd_vrt"], "P2")

        g = estimate_google_vrp("S2a_LOGIC_CRITICAL", "T0")
        self.assertEqual(g["estimated_usd"], 50000.0)

        m = estimate_meta_bounty("deeplink_intent_ato", "zero_click", "diamond")
        self.assertEqual(m["with_bonus_usd"], 169000.0)

        # CLI smoke test
        rc = cli_main(["check", "https://accountscenter.instagram.com", "-p", "meta-bug-bounty"])
        self.assertEqual(rc, 0)
        rc_block = cli_main(["check", "https://support.google.com", "-p", "google-vrp-web-cloud"])
        self.assertEqual(rc_block, 2)


if __name__ == "__main__":
    unittest.main()
