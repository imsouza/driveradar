"""Read-model projections for clients (CQRS-style query side).

``/api/data`` carries the complete audit ledger (~400 KB). The dashboard first paint only
needs four verdicts, a handful of alerts and freshness metadata. ``OverviewProjector``
derives those lean views from the canonical snapshot without mutating it.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Mapping

from radar_core.domain.decision import ReleaseDecisionPolicy

VENDOR_ORDER = ("nvidia", "amd", "intel", "windows")
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "info": 3}
_ACTION_TO_VERDICT = {"install": "install", "observe": "observe", "wait": "wait", "do_not_install": "avoid"}
MAX_OVERVIEW_ALERTS = 8

_DRIVER_PUBLIC_FIELDS = (
    "version",
    "release_date",
    "channel",
    "os_build",
    "file_size",
    "sha256",
    "download_link",
    "official_url",
    "source_url",
    "source_name",
    "release_notes_url",
    "source_status",
    "hotfix_available",
    "vote_target_id",
    "community",
)


def _verification_summary(verification: Mapping[str, Any] | None) -> dict[str, Any]:
    verification = verification or {}
    agreements = verification.get("agreements") or []
    publishers = []
    for item in agreements:
        name = str(item.get("publisher") or item.get("source_name") or "").strip()
        if name and name not in publishers:
            publishers.append(name)
    return {
        "score": int(verification.get("score") or 0),
        "label": verification.get("label"),
        "crossover_status": verification.get("crossover_status"),
        "primary_confirmed": bool(verification.get("primary_confirmed")),
        "independent_publishers": int(verification.get("independent_publishers") or 0),
        "conflict_count": len(verification.get("conflicts") or []),
        "publishers": publishers[:8],
    }


def _history_verdict(entry: Mapping[str, Any]) -> str | None:
    history = entry.get("verdict_history") or []
    if history and isinstance(history[-1], Mapping):
        return _ACTION_TO_VERDICT.get(str(history[-1].get("action") or ""))
    summary = entry.get("release_summary") or {}
    return _ACTION_TO_VERDICT.get(str(summary.get("recommendation_action") or ""))


class OverviewProjector:
    """Builds lean, client-ready read models from the canonical DriveRadar snapshot."""

    @staticmethod
    def decisions(payload: Mapping[str, Any], *, now_ts: float | None = None) -> dict[str, dict[str, Any]]:
        drivers = payload.get("drivers") or {}
        assessments = ((payload.get("advisor") or {}).get("assessments")) or {}
        return {
            vendor: ReleaseDecisionPolicy.decide(drivers[vendor], assessments.get(vendor), now_ts=now_ts).to_dict()
            for vendor in VENDOR_ORDER
            if isinstance(drivers.get(vendor), Mapping) and drivers[vendor].get("version")
        }

    @classmethod
    def with_decisions(cls, payload: Mapping[str, Any], *, now_ts: float | None = None) -> dict[str, Any]:
        """Shallow copy of the full payload where every driver carries its ``decision``."""
        decisions = cls.decisions(payload, now_ts=now_ts)
        drivers = payload.get("drivers") or {}
        out = dict(payload)
        out["drivers"] = {
            vendor: ({**driver, "decision": decisions[vendor]} if vendor in decisions else driver)
            for vendor, driver in drivers.items()
        }
        return out

    @classmethod
    def overview(cls, payload: Mapping[str, Any], *, now_ts: float | None = None) -> dict[str, Any]:
        now = int(now_ts if now_ts is not None else time.time())
        drivers = payload.get("drivers") or {}
        decisions = cls.decisions(payload, now_ts=now)
        cards: dict[str, dict[str, Any]] = {}
        for vendor, decision in decisions.items():
            driver = drivers[vendor]
            card = {key: driver.get(key) for key in _DRIVER_PUBLIC_FIELDS if driver.get(key) is not None}
            card["decision"] = decision
            card["verification"] = _verification_summary(driver.get("verification"))
            cards[vendor] = card

        tally = {"install": 0, "observe": 0, "wait": 0, "avoid": 0}
        for decision in decisions.values():
            tally[decision["verdict"]] += 1

        alerts = sorted(
            (
                {key: alert.get(key) for key in ("id", "title", "link", "source", "published_at", "vendors", "severity", "community")}
                for alert in (payload.get("security_alerts") or [])
                if isinstance(alert, Mapping) and alert.get("severity") != "info"
            ),
            key=lambda item: (_SEVERITY_RANK.get(str(item.get("severity")), 9), -_ts(item.get("published_at"))),
        )[:MAX_OVERVIEW_ALERTS]

        collection = payload.get("collection") or {}
        audit = payload.get("source_audit") or {}
        return {
            "schema_version": payload.get("schema_version"),
            "status": payload.get("status"),
            "last_updated": payload.get("last_updated"),
            "cache_age_seconds": payload.get("cache_age_seconds"),
            "advisor_status": (payload.get("advisor") or {}).get("status"),
            "collection": {
                "collected_at": collection.get("collected_at"),
                "interval_seconds": collection.get("interval_seconds"),
                "configured_sources": collection.get("configured_sources") or audit.get("configured_sources"),
                "reachable_sources": collection.get("reachable_sources") or audit.get("reachable_sources"),
                "independent_publishers": collection.get("independent_publishers") or audit.get("independent_publishers"),
                "failed_sources": list(collection.get("failed_sources") or []),
            },
            "summary": tally,
            "drivers": cards,
            "security_alerts": alerts,
        }

    @staticmethod
    def sources(payload: Mapping[str, Any]) -> dict[str, Any]:
        """Public source-audit list (no internal error strings or latency internals)."""
        audit = payload.get("source_audit") or {}
        items = [
            {
                "name": src.get("name"),
                "publisher": src.get("publisher"),
                "tier": src.get("tier"),
                "url": src.get("url"),
                "reachable": src.get("status") == "reachable",
            }
            for src in audit.get("sources") or []
            if isinstance(src, Mapping) and src.get("name")
        ]
        items.sort(key=lambda item: (not item["reachable"], str(item.get("tier")), str(item.get("name")).casefold()))
        return {
            "audited_at": audit.get("audited_at"),
            "configured_sources": audit.get("configured_sources") or len(items),
            "reachable_sources": audit.get("reachable_sources") or sum(1 for item in items if item["reachable"]),
            "sources": items,
        }

    @staticmethod
    def vendor_detail(payload: Mapping[str, Any], vendor: str, *, now_ts: float | None = None) -> dict[str, Any] | None:
        driver = (payload.get("drivers") or {}).get(vendor)
        if not isinstance(driver, Mapping):
            return None
        assessment = (((payload.get("advisor") or {}).get("assessments")) or {}).get(vendor)
        history = []
        for entry in (payload.get("history") or {}).get(vendor) or []:
            if not isinstance(entry, Mapping):
                continue
            summary = entry.get("release_summary") or {}
            history.append({
                "version": entry.get("version"),
                "date": entry.get("date"),
                "channel": entry.get("channel"),
                "os_build": entry.get("os_build"),
                "verdict": _history_verdict(entry),
                "risk_level": summary.get("risk_level"),
                "headline": summary.get("headline"),
                "has_summary": bool(summary.get("summary")),
                "verification": {
                    "score": int((entry.get("verification") or {}).get("score") or 0),
                    "primary_confirmed": bool((entry.get("verification") or {}).get("primary_confirmed")),
                },
            })
        return {
            "vendor": vendor,
            "driver": dict(driver),
            "decision": ReleaseDecisionPolicy.decide(driver, assessment, now_ts=now_ts).to_dict(),
            "assessment": assessment,
            "history": history,
        }


def _ts(value: Any) -> float:
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0
