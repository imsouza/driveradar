"""State Pattern with Asymmetric Schmitt-Trigger Hysteresis for Driver Verdicts.

Guarantees deterministic stability:
1. Immediate upward escalation when corroborated evidence crosses Critical/High bounds.
2. Zero-Failure Soak Qualification: any unresolved defect claim recorded in the
   persistent ledger blocks 96h timer graduation to 'install'.
3. Schmitt-Trigger Downward Deadband + Multi-Cycle Quorum: prevents hourly oscillation
   ('install <-> wait <-> do_not_install') on identical or slightly shifting feeds.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .reliability import (
    DempsterShaferBelief,
    EmpiricalBernsteinEstimate,
    WaldSprtResult,
    WeibullExposureResult,
)
from .specifications import ClaimPolarity

CRITICAL_DEFECT_CATS = frozenset({"recalled", "hardware_damage", "data_loss", "system_crash"})


@dataclass(frozen=True)
class ScientificVerdict:
    action: str
    post_soak_action: str
    risk_level: str
    risk_score: int
    raw_unsmoothed_score: int
    categories: list[str]
    critical_reasons: list[str]
    hysteresis_locked: bool
    soak_blocked_by_incidents: bool
    statistical_proof: dict[str, Any]


class VerdictStateMachine:
    """Deterministic finite-state automaton with Schmitt-trigger hysteresis."""

    # Upward escalation thresholds
    CRITICAL_UP_SCORE = 80
    HIGH_UP_SCORE = 55

    # Downward de-escalation Schmitt deadbands (22pt and 20pt hysteresis bands)
    CRITICAL_DOWN_SCORE = 58
    HIGH_DOWN_SCORE = 35
    DOWNGRADE_CONFIRMATION_CYCLES = 3

    @classmethod
    def evaluate(
        cls,
        *,
        admitted_claims: list[dict[str, Any]],
        quarantined_count: int,
        belief: DempsterShaferBelief,
        bernstein: EmpiricalBernsteinEstimate,
        exposure: WeibullExposureResult,
        sprt: WaldSprtResult,
        n_eff: float,
        cluster_count: int,
        maturity: dict[str, Any],
        channel: str | None,
        has_version_conflicts: bool,
        previous_state: dict[str, Any] | None = None,
    ) -> tuple[ScientificVerdict, dict[str, Any]]:
        chan_low = str(channel or "").casefold()
        is_preview_or_beta = any(tok in chan_low for tok in ("preview", "optional", "opcional", "beta", "hotfix"))
        is_security_b = "patch tuesday" in chan_low or "out-of-band" in chan_low

        defect_claims = [
            c for c in admitted_claims
            if c.get("polarity") == ClaimPolarity.INTRODUCES_DEFECT.value
        ]
        routine_claims = [
            c for c in admitted_claims
            if c.get("polarity") == ClaimPolarity.ROUTINE_KNOWN_ISSUE.value
        ]
        fix_claims = [
            c for c in admitted_claims
            if c.get("polarity") == ClaimPolarity.FIXES_DEFECT.value
        ]

        categories: list[str] = []
        for c in [*defect_claims, *routine_claims]:
            cat = str(c.get("defect_category") or "")
            if cat and cat != "none" and cat not in categories:
                categories.append(cat)
        if is_preview_or_beta and "preview_channel" not in categories:
            categories.append("preview_channel")
        if has_version_conflicts and "hotfix_pending" not in categories:
            categories.append("hotfix_pending")

        # Distinct publishers reporting unmitigated defects
        primary_critical_claims = [
            c for c in defect_claims
            if str(c.get("tier") or "").lower() in {"primary", "authority"}
            and str(c.get("defect_category") or "") in CRITICAL_DEFECT_CATS
        ]
        non_primary_defect_pubs = {
            str(c.get("publisher") or "").strip().casefold()
            for c in defect_claims
            if str(c.get("tier") or "").lower() not in {"primary", "community", "social"}
            and str(c.get("publisher") or "").strip()
        }
        critical_cat_defect_pubs = {
            str(c.get("publisher") or "").strip().casefold()
            for c in defect_claims
            if str(c.get("defect_category") or "") in CRITICAL_DEFECT_CATS
            and str(c.get("publisher") or "").strip()
        }

        corroborated_critical = bool(
            primary_critical_claims
            or (len(non_primary_defect_pubs) >= 2 and (sprt.decision == "reject_safe" or len(critical_cat_defect_pubs) >= 2))
            or (len(critical_cat_defect_pubs) >= 1 and belief.bel_defect >= 0.78 and sprt.llr >= sprt.upper_bound_a)
        )

        # Deterministic continuous risk score mapping [0..100]
        if corroborated_critical:
            raw_score = min(98, max(84, round(72 + 26 * belief.bel_defect)))
            raw_level = "critical"
            raw_action = "do_not_install"
        elif defect_claims or "hotfix_pending" in categories:
            # At least 1 unmitigated defect report or official hotfix pending -> High / Wait
            base_high = 58 + round(20 * belief.bel_defect)
            if len(non_primary_defect_pubs) == 1 and critical_cat_defect_pubs:
                base_high = max(68, base_high)
            raw_score = min(79, max(56, base_high))
            raw_level = "high"
            raw_action = "wait"
        elif is_preview_or_beta:
            raw_score = min(50, 34 + 3 * len(routine_claims))
            raw_level = "moderate"
            raw_action = "wait"
        elif len(routine_claims) >= 2:
            raw_score = min(44, 26 + 4 * len(routine_claims))
            raw_level = "moderate"
            raw_action = "install"
        else:
            # Clean WHQL/GA release: uncertainty shrinks as Weibull exposure grows
            residual_uncertainty_penalty = round(10 * (1.0 - exposure.effective_exposure))
            raw_score = max(6, min(22, 10 + residual_uncertainty_penalty + (4 if routine_claims else 0)))
            raw_level = "low"
            raw_action = "install"

        # Apply Schmitt-Trigger Asymmetric Hysteresis against persisted state for THIS exact version
        hysteresis_locked = False
        prev_action = str((previous_state or {}).get("current_action") or "")
        prev_level = str((previous_state or {}).get("current_level") or "")
        low_streak = int((previous_state or {}).get("low_score_streak") or 0)

        eff_score = raw_score
        eff_level = raw_level
        eff_action = raw_action

        if prev_action == "do_not_install" and raw_action != "do_not_install":
            if raw_score <= cls.CRITICAL_DOWN_SCORE:
                low_streak += 1
            else:
                low_streak = 0
            if low_streak < cls.DOWNGRADE_CONFIRMATION_CYCLES:
                hysteresis_locked = True
                eff_action = "do_not_install"
                eff_level = "critical"
                eff_score = max(82, raw_score)
            else:
                # Step down at most one rung to 'wait' first, never jumping Critical -> Install
                eff_action = "wait"
                eff_level = "high" if raw_score >= 36 else "moderate"
                eff_score = max(45, raw_score)
                low_streak = 0
        elif prev_action == "wait" and prev_level == "high" and raw_action == "install":
            if raw_score <= cls.HIGH_DOWN_SCORE and not defect_claims:
                low_streak += 1
            else:
                low_streak = 0
            if low_streak < cls.DOWNGRADE_CONFIRMATION_CYCLES:
                hysteresis_locked = True
                eff_action = "wait"
                eff_level = "high"
                eff_score = max(56, raw_score)
            else:
                low_streak = 0
        else:
            low_streak = 0

        # Zero-Failure Soak & Weibull Exposure Gate
        in_time_quarantine = bool(maturity.get("in_quarantine"))
        fixes_urgent_cve = is_security_b or any(
            c.get("defect_category") == "security" for c in fix_claims
        )
        security_bypass = bool(
            eff_level == "low"
            and not defect_claims
            and not is_preview_or_beta
            and "hotfix_pending" not in categories
            and fixes_urgent_cve
        )

        # Even if 96h elapsed, if SPRT has not accepted H0 due to active defect incidents, block 'install'
        soak_blocked_by_incidents = bool(
            not in_time_quarantine
            and defect_claims
            and eff_action == "install"
        )
        if soak_blocked_by_incidents:
            eff_action = "wait"
            eff_level = "high" if eff_score >= 55 else "moderate"

        post_soak_action = eff_action
        if in_time_quarantine and not security_bypass and eff_action == "install":
            eff_action = "observe"

        critical_reasons: list[str] = []
        if eff_level == "critical":
            seen_urls: set[str] = set()
            for c in [*primary_critical_claims, *defect_claims]:
                url = str(c.get("url") or "").strip()
                if url and url in seen_urls:
                    continue  # syndicated copies of one article count once
                if url:
                    seen_urls.add(url)
                title_or_exc = str(c.get("excerpt") or c.get("title") or "").strip()
                pub = str(c.get("publisher") or "").strip()
                formatted = f"[{pub}] {title_or_exc}" if pub and pub.lower() not in title_or_exc.lower() else title_or_exc
                formatted = formatted[:220]
                if formatted and formatted not in critical_reasons:
                    critical_reasons.append(formatted)
                if len(critical_reasons) >= 3:
                    break

        next_persisted_state = {
            "current_action": eff_action,
            "current_level": eff_level,
            "current_score": eff_score,
            "peak_action": "do_not_install"
            if "do_not_install" in {prev_action, eff_action}
            else ("wait" if "wait" in {prev_action, eff_action} else eff_action),
            "low_score_streak": low_streak,
            "sprt_llr": round(sprt.llr, 4),
            "bel_defect": round(belief.bel_defect, 4),
            "bel_safe": round(belief.bel_safe, 4),
            "uncertainty": round(belief.uncertainty, 4),
            "conflict_k": round(belief.conflict_k, 4),
            "n_eff": n_eff,
        }

        proof = {
            "method": "dempster-shafer-yager + wald-sprt + weibull-exposure + schmitt-hysteresis-v2",
            "effective_sample_size_n_eff": n_eff,
            "independent_clusters": cluster_count,
            "admitted_claims": len(admitted_claims),
            "defect_claims": len(defect_claims),
            "mitigation_claims": len(fix_claims),
            "quarantined_cross_domain": quarantined_count,
            "dempster_shafer": belief.to_dict(),
            "empirical_bernstein_95": bernstein.to_dict(),
            "weibull_exposure": exposure.to_dict(),
            "wald_sprt": sprt.to_dict(),
            "hysteresis_locked": hysteresis_locked,
            "soak_blocked_by_incidents": soak_blocked_by_incidents,
            "security_bypass": security_bypass,
        }

        return (
            ScientificVerdict(
                action=eff_action,
                post_soak_action=post_soak_action,
                risk_level=eff_level,
                risk_score=eff_score,
                raw_unsmoothed_score=raw_score,
                categories=categories[:5],
                critical_reasons=critical_reasons,
                hysteresis_locked=hysteresis_locked,
                soak_blocked_by_incidents=soak_blocked_by_incidents,
                statistical_proof=proof,
            ),
            next_persisted_state,
        )
