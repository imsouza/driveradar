"""User-facing release decision: the single answer to "should I install this?".

The statistical pipeline (``state_machine``/``reliability``) and the AI advisor produce
rich, technical output. Clients only need one clear, conservative verdict plus a short
justification. This module is the *single source of truth* for that projection so the
Web dashboard and the Windows desktop app never re-derive risk rules on their own.

Pure domain code: no I/O, no framework imports, deterministic for a given input.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Mapping


class Verdict(str, Enum):
    """Plain-language verdicts shown to end users (ordered by severity)."""

    INSTALL = "install"
    OBSERVE = "observe"
    WAIT = "wait"
    AVOID = "avoid"


class Tone(str, Enum):
    SAFE = "safe"
    SOAK = "soak"
    CAUTION = "caution"
    DANGER = "danger"


# Internal pipeline actions -> public verdicts.
_ACTION_TO_VERDICT: dict[str, Verdict] = {
    "install": Verdict.INSTALL,
    "observe": Verdict.OBSERVE,
    "wait": Verdict.WAIT,
    "do_not_install": Verdict.AVOID,
}

_VERDICT_TONE: dict[Verdict, Tone] = {
    Verdict.INSTALL: Tone.SAFE,
    Verdict.OBSERVE: Tone.SOAK,
    Verdict.WAIT: Tone.CAUTION,
    Verdict.AVOID: Tone.DANGER,
}

_SEVERITY_ORDER: dict[Verdict, int] = {
    Verdict.INSTALL: 0,
    Verdict.OBSERVE: 1,
    Verdict.WAIT: 2,
    Verdict.AVOID: 3,
}

_RISK_LEVELS = ("low", "moderate", "high", "critical")
ESCALATION_VISIBLE_SECONDS = 7 * 86_400
MAX_KEY_POINTS = 3


@dataclass(frozen=True)
class SoakProgress:
    day: int
    total_days: int
    remaining_hours: float
    progress_pct: int


@dataclass(frozen=True)
class Escalation:
    from_verdict: str
    to_verdict: str
    changed_at: int


@dataclass(frozen=True)
class ReleaseDecision:
    """Immutable, serialisable verdict for one vendor release."""

    verdict: Verdict
    tone: Tone
    risk_level: str
    risk_score: int
    confidence: str
    reason_code: str
    reason: str = ""
    headline: str = ""
    key_points: tuple[str, ...] = field(default_factory=tuple)
    caveat: bool = False
    data_fresh: bool = True
    soak: SoakProgress | None = None
    escalation: Escalation | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["verdict"] = self.verdict.value
        payload["tone"] = self.tone.value
        payload["key_points"] = list(self.key_points)
        return payload


def _clean_texts(values: Any, limit: int = MAX_KEY_POINTS) -> list[str]:
    out: list[str] = []
    if not isinstance(values, list):
        return out
    for value in values:
        text = value.get("text") if isinstance(value, Mapping) else value
        text = " ".join(str(text or "").split())
        if text and text not in out:
            out.append(text[:240])
        if len(out) >= limit:
            break
    return out


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(round(float(value)))
    except (TypeError, ValueError):
        return default


class ReleaseDecisionPolicy:
    """Strategy that collapses pipeline + advisor output into one conservative verdict.

    Precedence (most authoritative first):
      1. ``scientific_verdict`` (deterministic statistical engine)
      2. advisor ``recommendation.action`` (deterministic policy + LLM narrative)
      3. safe default ``wait`` when nothing is known.

    The advisor may only make the verdict *stricter* (never relax the statistical engine).
    """

    @classmethod
    def decide(
        cls,
        driver: Mapping[str, Any] | None,
        assessment: Mapping[str, Any] | None = None,
        *,
        now_ts: float | None = None,
    ) -> ReleaseDecision:
        driver = driver or {}
        assessment = assessment if isinstance(assessment, Mapping) else {}
        now = int(now_ts if now_ts is not None else time.time())

        sci = driver.get("scientific_verdict") if isinstance(driver.get("scientific_verdict"), Mapping) else {}
        rec = assessment.get("recommendation") if isinstance(assessment.get("recommendation"), Mapping) else {}
        risk = assessment.get("risk_assessment") if isinstance(assessment.get("risk_assessment"), Mapping) else {}
        assessment_ready = assessment.get("status") == "ready" and (
            not assessment.get("version") or assessment.get("version") == driver.get("version")
        )

        verdict = _ACTION_TO_VERDICT.get(str(sci.get("action") or ""))
        if verdict is None:
            verdict = _ACTION_TO_VERDICT.get(str(rec.get("action") or ""), Verdict.WAIT) if assessment_ready else Verdict.WAIT
        advisor_verdict = _ACTION_TO_VERDICT.get(str(rec.get("action") or "")) if assessment_ready else None
        if advisor_verdict is Verdict.AVOID and _SEVERITY_ORDER[advisor_verdict] > _SEVERITY_ORDER[verdict]:
            verdict = advisor_verdict

        risk_level = str(sci.get("risk_level") or risk.get("level") or "").lower()
        if risk_level not in _RISK_LEVELS:
            risk_level = "critical" if verdict is Verdict.AVOID else "moderate" if verdict is Verdict.WAIT else "low"
        if verdict is Verdict.AVOID:
            risk_level = "critical"
        risk_score = max(0, min(100, _int(sci.get("risk_score", risk.get("score")), 90 if verdict is Verdict.AVOID else 38)))
        categories = [str(c) for c in (sci.get("categories") or risk.get("categories") or [])]

        maturity = driver.get("maturity") if isinstance(driver.get("maturity"), Mapping) else {}
        soak = None
        if verdict is Verdict.OBSERVE or maturity.get("in_quarantine"):
            soak = SoakProgress(
                day=max(1, _int(maturity.get("soak_day"), 1)),
                total_days=max(1, _int(maturity.get("window_days"), 4)),
                remaining_hours=round(max(0.0, float(maturity.get("remaining_hours") or 0.0)), 1),
                progress_pct=max(0, min(100, _int(maturity.get("progress_pct"), 0))),
            )

        verification = driver.get("verification") if isinstance(driver.get("verification"), Mapping) else {}
        data_fresh = str(driver.get("source_status") or "verified") != "stale"
        confidence = cls._confidence(_int(verification.get("score")), bool(verification.get("primary_confirmed")), data_fresh)

        reason_code = cls._reason_code(verdict, risk_level, categories, maturity, sci)
        caveat = verdict is Verdict.INSTALL and risk_level in {"moderate", "high"}

        reason = ""
        headline = ""
        key_points: list[str] = []
        # Advisor text is only trusted when it is grounded in cited evidence; ungrounded
        # fallbacks ("wait for more evidence") would contradict the deterministic verdict.
        grounded = assessment_ready and bool(rec.get("citations"))
        if grounded:
            reason = " ".join(str(rec.get("reason") or "").split())[:360]
            headline = " ".join(str(assessment.get("headline") or "").split())[:200]
            if verdict in {Verdict.AVOID, Verdict.WAIT}:
                key_points = _clean_texts(risk.get("critical_reasons")) or _clean_texts(assessment.get("risk_signals"))
            else:
                key_points = _clean_texts(assessment.get("positive_signals")) or _clean_texts(assessment.get("highlights"))
                if caveat:
                    key_points = [*key_points[: MAX_KEY_POINTS - 1], *_clean_texts(assessment.get("risk_signals"), 1)]
        if not key_points:
            notes = driver.get("structured_notes") if isinstance(driver.get("structured_notes"), Mapping) else {}
            source = notes.get("known_issues") if verdict in {Verdict.AVOID, Verdict.WAIT} else notes.get("fixed_issues")
            key_points = _clean_texts(source)

        return ReleaseDecision(
            verdict=verdict,
            tone=_VERDICT_TONE[verdict],
            risk_level=risk_level,
            risk_score=risk_score,
            confidence=confidence,
            reason_code=reason_code,
            reason=reason,
            headline=headline,
            key_points=tuple(key_points[:MAX_KEY_POINTS]),
            caveat=caveat,
            data_fresh=data_fresh,
            soak=soak,
            escalation=cls._escalation(driver.get("verdict_change"), now),
        )

    @staticmethod
    def _confidence(verification_score: int, primary_confirmed: bool, data_fresh: bool) -> str:
        if not primary_confirmed:
            return "low"
        if verification_score >= 72 and data_fresh:
            return "high"
        if verification_score >= 50:
            return "medium"
        return "low"

    @staticmethod
    def _reason_code(
        verdict: Verdict,
        risk_level: str,
        categories: list[str],
        maturity: Mapping[str, Any],
        sci: Mapping[str, Any],
    ) -> str:
        if verdict is Verdict.AVOID:
            return "critical_reports"
        if verdict is Verdict.OBSERVE:
            return "soaking"
        if verdict is Verdict.WAIT:
            if sci.get("soak_blocked_by_incidents") or maturity.get("soak_blocked_by_incidents"):
                return "incidents_open"
            if "hotfix_pending" in categories:
                return "hotfix_pending"
            if "preview_channel" in categories:
                return "preview_build"
            if {"regression", "system_crash", "hardware_damage", "data_loss"} & set(categories):
                return "regressions_reported"
            return "insufficient_evidence"
        if maturity.get("security_bypass"):
            return "security_fix"
        if risk_level in {"moderate", "high"}:
            return "minor_issues"
        return "mature_clean"

    @staticmethod
    def _escalation(change: Any, now: int) -> Escalation | None:
        if not isinstance(change, Mapping) or not change.get("escalated"):
            return None
        changed_at = _int(change.get("changed_at"))
        if not changed_at or now - changed_at > ESCALATION_VISIBLE_SECONDS:
            return None
        from_v = _ACTION_TO_VERDICT.get(str(change.get("from_action") or ""), Verdict.WAIT)
        to_v = _ACTION_TO_VERDICT.get(str(change.get("to_action") or ""), Verdict.WAIT)
        return Escalation(from_verdict=from_v.value, to_verdict=to_v.value, changed_at=changed_at)
