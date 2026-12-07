"""Application Orchestrator (Facade Pattern) for Scientific Release Reliability.

Coordinates:
1. Ontology Domain & Version Coherence Specification Gate (`VendorOntologyDomainSpec`)
2. Persistent Content-Addressed SQLite Evidence Ledger (`EvidenceLedgerPort`)
3. Dong-Kish Independence Clustering, Dempster-Shafer/Yager Belief Fusion,
   Empirical Bernstein 95% Interval, Weibull Exposure, and Wald SPRT Strategies
4. Asymmetric Schmitt-Trigger Hysteresis State Machine (`VerdictStateMachine`)
5. Optional BerryBrain Headless Cognitive Sidecar Dossier Synchronization
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from ..domain.ports import CognitiveSidecarPort, EvidenceLedgerPort
from ..domain.reliability import (
    DempsterShaferYagerFusionStrategy,
    EmpiricalBernsteinConfidenceStrategy,
    IndependenceClusterDiscountStrategy,
    WaldSequentialRatioStrategy,
    WeibullExposureModel,
)
from ..domain.specifications import ClaimPolarity, DeterministicClaimExtractor
from ..domain.state_machine import ScientificVerdict, VerdictStateMachine


class ReliabilityEvaluationService:
    def __init__(
        self,
        ledger: EvidenceLedgerPort,
        sidecar: CognitiveSidecarPort | None = None,
    ) -> None:
        self.ledger = ledger
        self.sidecar = sidecar

    def evaluate_vendor_release(
        self,
        *,
        vendor: str,
        driver_info: dict[str, Any],
        technical_docs: list[dict[str, Any]],
        security_alerts: list[dict[str, Any]],
        reachable_sources: int = 45,
        now_ts: int | None = None,
    ) -> ScientificVerdict:
        ts = int(now_ts if now_ts is not None else time.time())
        version = str(driver_info.get("version") or "").strip()
        maturity = driver_info.get("maturity") or {}
        age_hours = maturity.get("age_hours")

        if not version:
            empty_exposure = WeibullExposureModel.evaluate(None, reachable_sources=reachable_sources)
            empty_belief = DempsterShaferYagerFusionStrategy.fuse([])
            empty_bern = EmpiricalBernsteinConfidenceStrategy.estimate([])
            empty_sprt = WaldSequentialRatioStrategy.evaluate([], exposure=empty_exposure, n_eff=0.0)
            verdict, _ = VerdictStateMachine.evaluate(
                admitted_claims=[],
                quarantined_count=0,
                belief=empty_belief,
                bernstein=empty_bern,
                exposure=empty_exposure,
                sprt=empty_sprt,
                n_eff=0.0,
                cluster_count=0,
                maturity=maturity,
                channel=driver_info.get("channel"),
                has_version_conflicts=False,
                previous_state=None,
            )
            return verdict

        # 1. Extract & ontology-filter claims from current cycle's raw primary + secondary documents
        extracted = DeterministicClaimExtractor.extract_from_Release_and_docs(
            vendor=vendor,
            version=version,
            driver_info=driver_info,
            technical_docs=technical_docs,
            security_alerts=security_alerts,
        )
        self.ledger.record_claims(vendor, version, [c.to_dict() for c in extracted], ts)

        # 2. Read cumulative persistent admitted claims (immune to RSS FIFO sliding-window amnesia)
        admitted_claims = self.ledger.get_claims(vendor, version, status="admitted")
        quarantined_count = self.ledger.count_quarantined(vendor, version)

        # 3. Statistical Crossover Fusion & Sequential Hypothesis Testing
        observations, n_eff, cluster_count = IndependenceClusterDiscountStrategy.evaluate(admitted_claims)
        exposure = WeibullExposureModel.evaluate(
            float(age_hours) if age_hours is not None else None,
            reachable_sources=reachable_sources,
        )
        belief = DempsterShaferYagerFusionStrategy.fuse(
            observations,
            weibull_exposure=exposure.effective_exposure,
        )
        bernstein = EmpiricalBernsteinConfidenceStrategy.estimate(observations)

        chan_low = str(driver_info.get("channel") or "").casefold()
        is_urgent_sec = ("patch tuesday" in chan_low or "out-of-band" in chan_low) or any(
            c.get("polarity") == ClaimPolarity.FIXES_DEFECT.value and c.get("defect_category") == "security"
            for c in admitted_claims
        )
        sprt = WaldSequentialRatioStrategy.evaluate(
            observations,
            exposure=exposure,
            n_eff=n_eff,
            is_urgent_security_patch=is_urgent_sec,
        )

        # 4. Asymmetric Schmitt-Trigger Hysteresis State Machine
        prev_state = self.ledger.get_verdict_state(vendor, version)
        conflicts = (driver_info.get("verification") or {}).get("conflicts") or []
        verdict, next_state = VerdictStateMachine.evaluate(
            admitted_claims=admitted_claims,
            quarantined_count=quarantined_count,
            belief=belief,
            bernstein=bernstein,
            exposure=exposure,
            sprt=sprt,
            n_eff=n_eff,
            cluster_count=cluster_count,
            maturity=maturity,
            channel=driver_info.get("channel"),
            has_version_conflicts=bool(conflicts),
            previous_state=prev_state,
        )
        self.ledger.save_verdict_state(vendor, version, next_state, ts)

        # 5. Optional BerryBrain Headless Sidecar Dossier Sync (non-blocking circuit-broken)
        if self.sidecar is not None and getattr(self.sidecar, "configured", False):
            dossier_md = self._build_prov_markdown_dossier(vendor, version, driver_info, verdict, admitted_claims)
            self.sidecar.sync_release_dossier(
                vendor,
                version,
                dossier_md,
                {"action": verdict.action, "risk_score": verdict.risk_score},
            )

        return verdict

    def vendor_evidence_fingerprint(self, vendor: str, version: str, verdict: ScientificVerdict) -> str:
        """Per-vendor isolated hash so unrelated alerts on Vendor B never re-trigger LLM prose on Vendor A."""
        claims = self.ledger.get_claims(vendor, version, status="admitted")
        compact = {
            "vendor": vendor,
            "version": version,
            "action": verdict.post_soak_action,
            "level": verdict.risk_level,
            "score": verdict.risk_score,
            "claims": [c.get("claim_hash") for c in claims],
        }
        return hashlib.sha256(json.dumps(compact, sort_keys=True).encode("utf-8")).hexdigest()

    @staticmethod
    def _build_prov_markdown_dossier(
        vendor: str,
        version: str,
        driver_info: dict[str, Any],
        verdict: ScientificVerdict,
        admitted_claims: list[dict[str, Any]],
    ) -> str:
        proof = verdict.statistical_proof
        ds = proof["dempster_shafer"]
        sprt = proof["wald_sprt"]
        lines = [
            "---",
            f"vendor: {vendor}",
            f"version: \"{version}\"",
            f"release_date: \"{driver_info.get('release_date') or ''}\"",
            f"verdict_action: {verdict.action}",
            f"risk_level: {verdict.risk_level}",
            f"risk_score: {verdict.risk_score}",
            f"n_eff: {proof['effective_sample_size_n_eff']}",
            f"bel_defect: {ds['bel_defect']}",
            f"bel_safe: {ds['bel_safe']}",
            f"sprt_llr: {sprt['llr']}",
            "---",
            f"# DriveRadar Epistemic Dossier: {vendor.upper()} {version}",
            "",
            f"- **Deterministic Action**: `{verdict.action}` (Risk `{verdict.risk_level}` · `{verdict.risk_score}/100`)",
            f"- **Effective Independent Publishers ($N_{{\\text{{eff}}}}$)**: `{proof['effective_sample_size_n_eff']}`",
            f"- **Dempster-Shafer**: `Bel(Defect)={ds['bel_defect']}`, `Bel(Safe)={ds['bel_safe']}`, `U={ds['uncertainty']}`, `K={ds['conflict_k']}`",
            f"- **Wald SPRT**: `LLR={sprt['llr']}` (`[{sprt['lower_bound_b']}, {sprt['upper_bound_a']}]` -> `{sprt['decision']}`)",
            "",
            "## Admitted Provenance Claims",
        ]
        for c in admitted_claims[:20]:
            lines.append(
                f"- **[{c.get('publisher')}]** (`{c.get('tier')}` · `{c.get('polarity')}` · `{c.get('defect_category')}`): "
                f"{c.get('title')} — {c.get('url')}"
            )
        return "\n".join(lines) + "\n"
