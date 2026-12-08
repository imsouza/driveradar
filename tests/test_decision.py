"""Tests for the user-facing decision layer, read-model projections and regression fixes."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from radar_core.application.overview_service import OverviewProjector  # noqa: E402
from radar_core.domain.decision import ReleaseDecisionPolicy, Tone, Verdict  # noqa: E402
from radar_core.domain.models import DomainValidationError  # noqa: E402
from radar_core.domain.release_key import ReleaseKey, UnknownVendorError, normalize_lang  # noqa: E402

NOW = 1_800_000_000


def _driver(action="install", level="low", score=10, **extra):
    base = {
        "version": "600.10",
        "release_date": "2026-11-01",
        "source_status": "verified",
        "verification": {"score": 88, "primary_confirmed": True, "agreements": [], "conflicts": []},
        "maturity": {"in_quarantine": False, "soak_day": 4, "window_days": 4, "remaining_hours": 0, "progress_pct": 100},
        "scientific_verdict": {"action": action, "risk_level": level, "risk_score": score, "categories": []},
    }
    base.update(extra)
    return base


def _assessment(action="install", reason="Grounded reason.", citations=True, **extra):
    base = {
        "status": "ready",
        "version": "600.10",
        "headline": "Headline",
        "recommendation": {
            "action": action,
            "reason": reason,
            "citations": [{"publisher": "Vendor", "url": "https://vendor.test/notes"}] if citations else [],
        },
        "risk_assessment": {"level": "low", "score": 10, "critical_reasons": []},
        "positive_signals": [{"text": "Fixes stutter in Game A."}],
        "risk_signals": [{"text": "Crash in Game B."}],
    }
    base.update(extra)
    return base


class ReleaseDecisionPolicyTests(unittest.TestCase):
    def test_maps_every_pipeline_action_to_plain_verdict(self):
        cases = {
            "install": (Verdict.INSTALL, Tone.SAFE),
            "observe": (Verdict.OBSERVE, Tone.SOAK),
            "wait": (Verdict.WAIT, Tone.CAUTION),
            "do_not_install": (Verdict.AVOID, Tone.DANGER),
        }
        for action, (verdict, tone) in cases.items():
            decision = ReleaseDecisionPolicy.decide(_driver(action=action), now_ts=NOW)
            self.assertEqual((decision.verdict, decision.tone), (verdict, tone), action)

    def test_scientific_verdict_is_authoritative_over_lenient_advisor(self):
        decision = ReleaseDecisionPolicy.decide(_driver(action="wait", level="high", score=60), _assessment("install"), now_ts=NOW)
        self.assertEqual(decision.verdict, Verdict.WAIT)

    def test_advisor_can_only_escalate_to_avoid(self):
        decision = ReleaseDecisionPolicy.decide(_driver(action="install"), _assessment("do_not_install"), now_ts=NOW)
        self.assertEqual(decision.verdict, Verdict.AVOID)
        self.assertEqual(decision.risk_level, "critical")

    def test_missing_data_defaults_to_conservative_wait(self):
        decision = ReleaseDecisionPolicy.decide({"version": "1.0"}, None, now_ts=NOW)
        self.assertEqual(decision.verdict, Verdict.WAIT)
        self.assertEqual(decision.confidence, "low")

    def test_ungrounded_advisor_text_never_contradicts_verdict(self):
        decision = ReleaseDecisionPolicy.decide(
            _driver(action="install"),
            _assessment("install", reason="Aguardar até haver evidências.", citations=False),
            now_ts=NOW,
        )
        self.assertEqual(decision.verdict, Verdict.INSTALL)
        self.assertEqual(decision.reason, "")
        self.assertEqual(decision.reason_code, "mature_clean")

    def test_install_with_moderate_risk_is_flagged_as_caveat(self):
        decision = ReleaseDecisionPolicy.decide(_driver(level="moderate", score=40), _assessment(), now_ts=NOW)
        self.assertTrue(decision.caveat)
        self.assertEqual(decision.reason_code, "minor_issues")
        self.assertIn("Crash in Game B.", decision.key_points)

    def test_soak_progress_exposed_while_observing(self):
        drv = _driver(action="observe", maturity={"in_quarantine": True, "soak_day": 2, "window_days": 4, "remaining_hours": 40.25, "progress_pct": 58})
        decision = ReleaseDecisionPolicy.decide(drv, now_ts=NOW)
        self.assertIsNotNone(decision.soak)
        self.assertEqual(decision.soak.day, 2)
        self.assertEqual(decision.reason_code, "soaking")

    def test_stale_data_lowers_confidence(self):
        decision = ReleaseDecisionPolicy.decide(_driver(source_status="stale"), now_ts=NOW)
        self.assertFalse(decision.data_fresh)
        self.assertNotEqual(decision.confidence, "high")

    def test_recent_escalation_surfaces_and_expires(self):
        change = {"from_action": "install", "to_action": "do_not_install", "escalated": True, "changed_at": NOW - 3600}
        recent = ReleaseDecisionPolicy.decide(_driver(action="do_not_install", level="critical", score=90, verdict_change=change), now_ts=NOW)
        self.assertEqual(recent.escalation.to_verdict, "avoid")
        old = ReleaseDecisionPolicy.decide(_driver(verdict_change={**change, "changed_at": NOW - 30 * 86400}), now_ts=NOW)
        self.assertIsNone(old.escalation)

    def test_wait_reason_codes(self):
        preview = _driver(action="wait", level="high", score=60)
        preview["scientific_verdict"]["categories"] = ["preview_channel"]
        self.assertEqual(ReleaseDecisionPolicy.decide(preview, now_ts=NOW).reason_code, "preview_build")
        regression = _driver(action="wait", level="high", score=60)
        regression["scientific_verdict"]["categories"] = ["regression"]
        self.assertEqual(ReleaseDecisionPolicy.decide(regression, now_ts=NOW).reason_code, "regressions_reported")

    def test_to_dict_is_json_serialisable(self):
        payload = ReleaseDecisionPolicy.decide(_driver(), _assessment(), now_ts=NOW).to_dict()
        self.assertEqual(json.loads(json.dumps(payload))["verdict"], "install")


class OverviewProjectorTests(unittest.TestCase):
    def _payload(self):
        return {
            "schema_version": 4,
            "status": "success",
            "last_updated": NOW,
            "collection": {"collected_at": NOW, "configured_sources": 10, "reachable_sources": 9, "failed_sources": []},
            "drivers": {
                "nvidia": _driver(action="do_not_install", level="critical", score=90),
                "amd": _driver(),
                "intel": {"version": None},
            },
            "advisor": {"status": "ready", "assessments": {"amd": _assessment()}},
            "history": {"nvidia": [{"version": "600.10", "date": "2026-11-01", "verdict_history": [{"action": "wait"}], "release_summary": {"headline": "H"}}]},
            "security_alerts": [
                {"id": "a1", "title": "Marketing", "severity": "info", "published_at": "2026-11-01T00:00:00+00:00"},
                {"id": "a2", "title": "Medium", "severity": "medium", "published_at": "2026-11-03T00:00:00+00:00"},
                {"id": "a3", "title": "Zero-day", "severity": "critical", "published_at": "2026-11-02T00:00:00+00:00"},
            ],
        }

    def test_overview_is_lean_and_sorted(self):
        overview = OverviewProjector.overview(self._payload(), now_ts=NOW)
        self.assertEqual(set(overview["drivers"]), {"nvidia", "amd"})
        self.assertEqual(overview["summary"], {"install": 1, "observe": 0, "wait": 0, "avoid": 1})
        self.assertEqual([a["id"] for a in overview["security_alerts"]], ["a3", "a2"])
        self.assertNotIn("history", overview)
        self.assertNotIn("structured_notes", overview["drivers"]["amd"])

    def test_vendor_detail_contains_compact_history(self):
        detail = OverviewProjector.vendor_detail(self._payload(), "nvidia", now_ts=NOW)
        self.assertEqual(detail["decision"]["verdict"], "avoid")
        self.assertEqual(detail["history"][0]["verdict"], "wait")
        self.assertIsNone(OverviewProjector.vendor_detail(self._payload(), "windows"))


class ReleaseKeyTests(unittest.TestCase):
    def test_parsing_rules(self):
        self.assertEqual(ReleaseKey.parse(" NVIDIA ", "621.47"), ReleaseKey("nvidia", "621.47"))
        with self.assertRaises(UnknownVendorError):
            ReleaseKey.parse("matrox")
        for bad in ("../etc", "a" * 41, "1 2", ""):
            with self.assertRaises(DomainValidationError):
                ReleaseKey.parse("amd", bad)
        self.assertEqual(normalize_lang("xx"), "pt-BR")
        self.assertEqual(normalize_lang("fr"), "fr")


class ClauseSplitRegressionTests(unittest.TestCase):
    def test_version_decimals_do_not_split_defect_excerpt(self):
        from radar_core.domain.specifications import DeterministicClaimExtractor

        classified = DeterministicClaimExtractor._classify_document_defect(
            "Driver NVIDIA 621.47 está causando tela preta e crashes em jogos", ""
        )
        self.assertIsNotNone(classified)
        self.assertIn("621.47", classified[3])

    def test_advisor_clause_split_keeps_versions(self):
        import advisor

        parts = advisor._split_clauses("GeForce 621.47 users report black screens. Fixed in 621.52")
        self.assertEqual(parts[0], "GeForce 621.47 users report black screens")
        self.assertIn("621.52", parts[1])


class OverviewEndpointTests(unittest.TestCase):
    def test_overview_and_vendor_endpoints(self):
        from fastapi.testclient import TestClient

        import app as web_app
        from service import DriveRadarService

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            snapshot = {
                "schema_version": 4,
                "status": "success",
                "last_updated": int(time.time()),
                "collection": {"collected_at": int(time.time())},
                "drivers": {"amd": _driver()},
                "history": {"amd": []},
                "security_alerts": [],
                "advisor": {"status": "ready", "assessments": {}},
            }
            (tmp_path / "snapshot.json").write_text(json.dumps(snapshot), encoding="utf-8")
            svc = DriveRadarService(state_path=tmp_path / "bot_state.json", cache_ttl=3600, use_shared_snapshot=True)
            original = web_app.service
            web_app.service = svc
            try:
                client = TestClient(web_app.app)
                overview = client.get("/driveradar/api/overview?lang=en")
                self.assertEqual(overview.status_code, 200)
                self.assertEqual(overview.json()["drivers"]["amd"]["decision"]["verdict"], "install")
                self.assertIn("Content-Security-Policy", overview.headers)
                self.assertEqual(client.get("/driveradar/api/vendor/amd").status_code, 200)
                self.assertEqual(client.get("/driveradar/api/vendor/matrox").status_code, 404)
                self.assertEqual(client.get("/driveradar/api/history/amd/..%2F..").status_code, 400)
            finally:
                web_app.service = original


if __name__ == "__main__":
    unittest.main()
