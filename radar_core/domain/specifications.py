"""Specification Pattern for Domain Ontology Gates & Causal Claim Extraction.

Prevents cross-domain entity contamination (e.g. Intel CPU Hyper-Threading microcode
news polluting Intel Arc GPU driver assessments, or AMD Ryzen BIOS advisories
polluting Radeon Adrenalin driver risk scores) and distinguishes defect introduction
from defect remediation (causality polarity).
"""

from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class ClaimPolarity(str, Enum):
    INTRODUCES_DEFECT = "introduces_defect"
    FIXES_DEFECT = "fixes_defect"
    ROUTINE_KNOWN_ISSUE = "routine_known_issue"
    RELEASE_CONFIRMATION = "release_confirmation"
    AMBIENT_CONTEXT = "ambient_context"


@dataclass(frozen=True)
class EvidenceClaim:
    claim_hash: str
    vendor: str
    version: str
    source_id: str
    publisher: str
    tier: str
    url: str
    title: str
    excerpt: str
    defect_category: str
    polarity: ClaimPolarity
    severity_weight: float
    published_at: str | None
    status: str = "admitted"
    quarantine_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["polarity"] = self.polarity.value
        return payload


class Specification(ABC, Generic[T]):
    """Composable GoF Specification Pattern."""

    @abstractmethod
    def is_satisfied_by(self, candidate: T) -> tuple[bool, str]:
        ...

    def __and__(self, other: Specification[T]) -> Specification[T]:
        return _AndSpecification(self, other)


class _AndSpecification(Specification[T]):
    def __init__(self, left: Specification[T], right: Specification[T]) -> None:
        self._left = left
        self._right = right

    def is_satisfied_by(self, candidate: T) -> tuple[bool, str]:
        ok_left, reason_left = self._left.is_satisfied_by(candidate)
        if not ok_left:
            return False, reason_left
        return self._right.is_satisfied_by(candidate)


_INTEL_GPU_ANCHOR_RE = re.compile(
    r"\b(?:intel\s+arc|arc\s+[ab]\d{3}|arc\s+graphics|iris\s+xe|xe\s+graphics|xe2|"
    r"graphics\s+driver|gpu\s+driver|wddm|whql|directx|d3d1[12]|vulkan|opengl|shader|"
    r"32\.0\.101\.\d{4}|101\.\d{4})\b",
    re.I,
)
_INTEL_NON_GPU_CONTAMINATION_RE = re.compile(
    r"\b(?:hyper[-\s]?threading|\bht\b\s+(?:flaw|bug|vulnerability|disable)|xeon|"
    r"microcode|bios\s+update|chipset\s+driver|wi-?fi\s+driver|bluetooth\s+driver|"
    r"ethernet|thunderbolt\s+firmware|vpro|management\s+engine|raptor\s+lake\s+instability)\b",
    re.I,
)

_AMD_GPU_ANCHOR_RE = re.compile(
    r"\b(?:radeon|adrenalin|rx\s*[56789]\d{2,3}\s*(?:xt|xtx|gre)?|rdna\s*[234]?|fsr|"
    r"amd\s+(?:gpu|graphics|display)?\s*drivers?|graphics\s+driver|gpu\s+driver|"
    r"wddm|whql|amdkmdag|2[4-9]\.(?:[1-9]|1[0-2])\.\d{1,2})\b",
    re.I,
)
_AMD_NON_GPU_CONTAMINATION_RE = re.compile(
    r"\b(?:epyc|threadripper|agesa|sinkclose|smm\s+lock|bios\s+patch|microcode|"
    r"ryzen\s+master\s+sdk|chipset\s+software\s+only)\b",
    re.I,
)

_NVIDIA_GPU_ANCHOR_RE = re.compile(
    r"\b(?:geforce|game\s+ready|studio\s+driver|rtx(?:\s*[2-6]\d{2}0|\s+gpus?)?|gtx\s*1\d{2}0|dlss|"
    r"nvidia\s+(?:gpu|graphics|display)?\s*drivers?|nvlddmkm|nvidia\s+app|g-sync|whql|[56]\d{2}\.\d{2})\b",
    re.I,
)
_NVIDIA_DATACENTER_CONTAMINATION_RE = re.compile(
    r"\b(?:gb200|nvl72|dgx|hgx|h100|h200|b100|b200|grace\s+hopper|triton\s+inference|"
    r"megatron|nvlink\s+switch|base\s+command|nemo\s+framework)\b",
    re.I,
)

_WINDOWS_CLIENT_ANCHOR_RE = re.compile(
    r"\b(?:windows\s+1[01]|kb5\d{5,7}|patch\s+tuesday|cumulative\s+update|"
    r"2[2-9]h[12]|windows\s+update|bitlocker|ntfs|win32k|wddm)\b",
    re.I,
)
_WINDOWS_NON_CLIENT_CONTAMINATION_RE = re.compile(
    r"\b(?:exchange\s+server|sharepoint\s+server|teams\s+outage|microsoft\s+365\s+outage|"
    r"azure\s+portal|dynamics\s+365|xbox\s+console\s+update|skype\s+for\s+business)\b",
    re.I,
)


class VendorOntologyDomainSpec(Specification[dict[str, Any]]):
    """Enforces strict domain/range ontology boundaries per hardware/OS vendor."""

    def __init__(self, vendor: str, target_version: str) -> None:
        self.vendor = vendor.strip().lower()
        self.target_version = str(target_version or "").strip()

    def is_satisfied_by(self, doc: dict[str, Any]) -> tuple[bool, str]:
        title = str(doc.get("title") or "")
        summary = str(doc.get("summary") or doc.get("excerpt") or "")
        combined = f"{title} {summary}".strip()
        if not combined:
            return False, "empty_document"

        # Primary release notes for the exact target version always satisfy domain scope.
        if str(doc.get("tier") or "").lower() == "primary" and self.target_version and self.target_version.lower() in combined.lower():
            return True, "primary_exact_version"

        if self.vendor == "intel":
            has_gpu = bool(_INTEL_GPU_ANCHOR_RE.search(combined))
            has_cpu_only = bool(_INTEL_NON_GPU_CONTAMINATION_RE.search(combined))
            if has_cpu_only and not has_gpu:
                return False, "ontology_quarantine:intel_cpu_or_firmware_not_arc_gpu"
            if not has_gpu:
                return False, "ontology_quarantine:missing_intel_graphics_anchor"
            return True, "intel_gpu_domain_ok"

        if self.vendor == "amd":
            has_gpu = bool(_AMD_GPU_ANCHOR_RE.search(combined))
            has_cpu_only = bool(_AMD_NON_GPU_CONTAMINATION_RE.search(combined))
            if has_cpu_only and not has_gpu:
                return False, "ontology_quarantine:amd_cpu_or_agesa_not_radeon_gpu"
            if not has_gpu:
                return False, "ontology_quarantine:missing_amd_radeon_anchor"
            return True, "amd_gpu_domain_ok"

        if self.vendor == "nvidia":
            has_gpu = bool(_NVIDIA_GPU_ANCHOR_RE.search(combined))
            has_dc_only = bool(_NVIDIA_DATACENTER_CONTAMINATION_RE.search(combined))
            if has_dc_only and not has_gpu:
                return False, "ontology_quarantine:nvidia_datacenter_not_geforce"
            if not has_gpu:
                return False, "ontology_quarantine:missing_nvidia_geforce_anchor"
            return True, "nvidia_gpu_domain_ok"

        if self.vendor == "windows":
            has_win = bool(_WINDOWS_CLIENT_ANCHOR_RE.search(combined))
            has_cloud_only = bool(_WINDOWS_NON_CLIENT_CONTAMINATION_RE.search(combined))
            if has_cloud_only and not has_win:
                return False, "ontology_quarantine:microsoft_cloud_not_windows_client"
            if re.search(r"\bwindows\s+server\b", combined, re.I) and not re.search(r"\bwindows\s+1[01]\b", combined, re.I):
                return False, "ontology_quarantine:windows_server_only"
            if not has_win:
                return False, "ontology_quarantine:missing_windows_client_anchor"
            return True, "windows_client_domain_ok"

        return False, "unsupported_vendor"


class VersionCoherenceSpec(Specification[dict[str, Any]]):
    """Rejects documents explicitly targeting a different version of the same vendor."""

    _PATTERNS = {
        "nvidia": re.compile(r"\b([56]\d{2}\.\d{2})\b"),
        "amd": re.compile(r"\b(2[4-9]\.(?:[1-9]|1[0-2])\.\d{1,2})\b"),
        "intel": re.compile(r"\b((?:32\.0\.)?101\.\d{4})\b"),
        "windows": re.compile(r"\b(KB5\d{6,7})\b", re.I),
    }

    def __init__(self, vendor: str, target_version: str) -> None:
        self.vendor = vendor.strip().lower()
        self.target_version = str(target_version or "").strip()
        self.aliases = {self.target_version.upper()}
        if self.target_version.startswith("32.0."):
            self.aliases.add(self.target_version.removeprefix("32.0.").upper())

    def is_satisfied_by(self, doc: dict[str, Any]) -> tuple[bool, str]:
        if not self.target_version or self.vendor not in self._PATTERNS:
            return True, "no_version_filter"
        # Do not reject hotfix conflict notices explicitly tagged by service
        if doc.get("is_newer_hotfix_notice"):
            return True, "newer_hotfix_notice"
        title = str(doc.get("title") or "")
        summary = str(doc.get("summary") or doc.get("excerpt") or "")
        title_vers = {m.group(1).upper() for m in self._PATTERNS[self.vendor].finditer(title)}
        if title_vers and not (title_vers & self.aliases):
            return False, f"ontology_quarantine:different_headline_version:{sorted(title_vers)[0]}"
        body_vers = {m.group(1).upper() for m in self._PATTERNS[self.vendor].finditer(f"{title} {summary}")}
        if body_vers and not (body_vers & self.aliases) and str(doc.get("tier") or "").lower() != "primary":
            return False, f"ontology_quarantine:different_body_version:{sorted(body_vers)[0]}"
        return True, "version_coherent"


# Deterministic defect taxonomy patterns (language-agnostic EN/PT/ES/FR/DE)
_MITIGATION_CUE_RE = re.compile(
    r"\b(?:fixes?|fixed|patches?|patched|mitigates?|mitigated|resolves?|resolved|"
    r"addresses?|addressed|corrig\w+|solucion\w+|remediat\w+|resuelv\w+|r[eé]sout)\b",
    re.I,
)
_LOCALIZED_GAME_KNOWN_ISSUE_RE = re.compile(
    r"\b(?:while\s+playing|when\s+launching|during\s+gameplay|in-game|alt\s*\+\s*tab|"
    r"intermittent\s+(?:application\s+crash|black\s+screen)|may\s+be\s+observed\s+(?:while|when)\s+(?:playing|launching))\b",
    re.I,
)
_OS_OR_BOOT_CRITICAL_CRASH_RE = re.compile(
    r"\b(?:boot\s*loop|bootloop|boot\s+failure|unbootable|fails?\s+to\s+boot|won'?t\s+boot|"
    r"n[aã]o\s+inicializa|falhas?\s+de\s+boot|widespread\s+bsod|bsod\s+loop|pxhlpa64\.sys|"
    r"(?:black|blank)\s+screens?\s+(?:after|upon|on)\s+(?:installing|updating|reboot|boot|login))\b",
    re.I,
)
_LEGAL_WARRANTY_BOILERPLATE_RE = re.compile(
    r"\b(?:product\s+warranty|applicable\s+.*?\bwarranty|void\s+any\s+applicable|"
    r"overclocking\s+(?:amd|intel|nvidia|processors?|gpus?)|outside\s+of\s+(?:official|factory)|"
    r"damages\s+caused\s+by\s+use|shortened\s+processor|limitation\s+of\s+liability)\b",
    re.I,
)
_NOTES_FOOTER_STOP_RE = re.compile(
    r"\b(?:package\s+contents|footnotes|disclaimer|attributions?|all\s+rights\s+reserved|"
    r"overclocking\s+amd\s+processors|amd\s+product\s+warranty|gd-\d{2,4})\b",
    re.I,
)
_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?:[;!?]+|\.+(?!\d)|\s+(?:mas|por[eé]m|contudo|entretanto|no\s+entanto|but|however|yet|"
    r"whereas|while\s+introducing|pero|sin\s+embargo|mais|cependant)\s+)",
    re.I,
)

_TAXONOMY_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "recalled",
        1.00,
        re.compile(
            r"\b(?:pulled\s+(?:by|from|the)\s+(?:vendor|nvidia|amd|intel|microsoft)|"
            r"recalled\s+(?:driver|update|release)|retirado\s+do\s+ar|emergency\s+recall|"
            r"driver\s+recalled|update\s+pulled)\b",
            re.I,
        ),
    ),
    (
        "hardware_damage",
        0.98,
        re.compile(
            r"(?:\b(?:ssd|nvme|storage|disco)\b.{0,80}\b(?:wear(?:ing)?\s+out|killing|thrash(?:ing)?|"
            r"desgaste\s+excessivo|grava[cç][oõ]es\s+(?:cont[ií]nuas\s+|excessivas)|excessive\s+writes|30\s*gb)\b"
            r"|\b(?:hardware\s+damage|dano\s+(?:ao|de)\s+hardware|superaquecimento|overheating|"
            r"brick(?:ed|ing)|fan(?:s)?\s+stop(?:ping)?|voltage\s+spike|burnout)\b)",
            re.I,
        ),
    ),
    (
        "data_loss",
        0.96,
        re.compile(
            r"\b(?:data\s+loss|perda\s+de\s+dados|(?:file\s*system|filesystem|ntfs|disk|drive|partition|project|autodesk)\s+"
            r"(?:files?\s+)?(?:unreadable|corrupt\w*)|corrup[cç][aã]o\s+de\s+(?:dados|arquivos|sistema)|"
            r"arquivos[^.]{0,50}(?:ileg[ií]veis|corrompidos)|bitlocker\s+(?:recovery\s+failure|lockout|bloqueio))\b",
            re.I,
        ),
    ),
    (
        "system_crash",
        0.90,
        re.compile(
            r"\b(?:boot\s*loop|bootloop|boot\s+failure|unbootable|fails?\s+to\s+boot|won'?t\s+boot|"
            r"n[aã]o\s+inicializa|falhas?\s+de\s+boot|widespread\s+bsod|bsod\s+loop|pxhlpa64\.sys|"
            r"black\s+screens?|blank\s+screens?|telas?\s+pretas?|perda\s+de\s+sinal|signal\s+loss|"
            r"lost\s+signal|no\s+display|system\s+freeze|hard\s+lock|schwarze[rn]?\s+bildschirm)\b",
            re.I,
        ),
    ),
    (
        "regression",
        0.66,
        re.compile(
            r"\b(?:unreal\s+engine\s*5[^.]{0,50}(?:crash\w*|instabil\w*|travament\w*)|"
            r"(?:crash(?:es|ing)?|travament\w*|bsod|tdr|driver\s+timeout|stutter\w*|fps\s+drop|"
            r"flicker\w*|regress(?:ion|[aã]o))\b)",
            re.I,
        ),
    ),
)


class DeterministicClaimExtractor:
    """Extracts canonical, provenance-hashed EvidenceClaims from raw source artifacts.

    Never evaluates LLM-generated prose, eliminating stochastic paraphrase feedback loops.
    """

    @staticmethod
    def _make_hash(*parts: str) -> str:
        digest_input = "|".join(p.strip().casefold() for p in parts)
        return hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:24]

    @classmethod
    def extract_from_Release_and_docs(
        cls,
        *,
        vendor: str,
        version: str,
        driver_info: dict[str, Any],
        technical_docs: list[dict[str, Any]],
        security_alerts: list[dict[str, Any]],
    ) -> list[EvidenceClaim]:
        claims: list[EvidenceClaim] = []
        if not version:
            return claims

        domain_spec = VendorOntologyDomainSpec(vendor, version) & VersionCoherenceSpec(vendor, version)
        structured = driver_info.get("structured_notes") or {}
        official_url = str(driver_info.get("release_notes_url") or driver_info.get("official_url") or "")
        rel_date = driver_info.get("release_date")
        vendor_pub = {"nvidia": "NVIDIA", "amd": "AMD", "intel": "Intel", "windows": "Microsoft"}.get(vendor, vendor.upper())

        # 1. Primary official structured release notes (authoritative vendor facts)
        if driver_info.get("verification", {}).get("primary_confirmed"):
            claims.append(
                EvidenceClaim(
                    claim_hash=cls._make_hash(vendor, version, vendor_pub, "release_confirmation", official_url),
                    vendor=vendor,
                    version=version,
                    source_id=f"{vendor}-primary",
                    publisher=vendor_pub,
                    tier="primary",
                    url=official_url,
                    title=f"Official {vendor_pub} release {version}",
                    excerpt=str(driver_info.get("channel") or "Official release"),
                    defect_category="none",
                    polarity=ClaimPolarity.RELEASE_CONFIRMATION,
                    severity_weight=0.0,
                    published_at=rel_date,
                )
            )

        for fixed_line in (structured.get("fixed_issues") or [])[:8]:
            txt = str(fixed_line or "").strip()
            if not txt:
                continue
            is_sec_fix = bool(re.search(r"\b(?:cve-\d|security|vulnerab|zero-day|0-day)\b", txt, re.I))
            claims.append(
                EvidenceClaim(
                    claim_hash=cls._make_hash(vendor, version, vendor_pub, "fixes", txt[:120]),
                    vendor=vendor,
                    version=version,
                    source_id=f"{vendor}-official-notes",
                    publisher=vendor_pub,
                    tier="primary",
                    url=official_url,
                    title=f"{vendor_pub} {version} Fixed Issue",
                    excerpt=txt[:320],
                    defect_category="security" if is_sec_fix else "regression",
                    polarity=ClaimPolarity.FIXES_DEFECT,
                    severity_weight=0.25 if is_sec_fix else 0.15,
                    published_at=rel_date,
                )
            )

        for known_line in (structured.get("known_issues") or [])[:8]:
            txt = str(known_line or "").strip()
            if not txt:
                continue
            matched_cat = "regression"
            matched_weight = 0.24
            is_severe_official = False
            for cat, weight, rx in _TAXONOMY_RULES[:4]:  # recalled, hardware_damage, data_loss, system_crash
                if not rx.search(txt) or _MITIGATION_CUE_RE.search(txt):
                    continue
                if cat == "system_crash" and _LOCALIZED_GAME_KNOWN_ISSUE_RE.search(txt) and not _OS_OR_BOOT_CRITICAL_CRASH_RE.search(txt):
                    # Single-game / in-game intermittent caveat in official notes is a routine known issue, not a system-wide brick
                    break
                matched_cat = cat
                matched_weight = weight
                is_severe_official = True
                break
            claims.append(
                EvidenceClaim(
                    claim_hash=cls._make_hash(vendor, version, vendor_pub, "known", txt[:120]),
                    vendor=vendor,
                    version=version,
                    source_id=f"{vendor}-official-notes",
                    publisher=vendor_pub,
                    tier="primary",
                    url=official_url,
                    title=f"{vendor_pub} {version} Official Known Issue",
                    excerpt=txt[:320],
                    defect_category=matched_cat,
                    polarity=ClaimPolarity.INTRODUCES_DEFECT if is_severe_official else ClaimPolarity.ROUTINE_KNOWN_ISSUE,
                    severity_weight=matched_weight,
                    published_at=rel_date,
                )
            )

        # 2. Official newer hotfix pending signal
        hotfix_avail = driver_info.get("hotfix_available")
        if isinstance(hotfix_avail, dict) and hotfix_avail.get("version"):
            hf_ver = str(hotfix_avail["version"])
            claims.append(
                EvidenceClaim(
                    claim_hash=cls._make_hash(vendor, version, vendor_pub, "hotfix_pending", hf_ver),
                    vendor=vendor,
                    version=version,
                    source_id=f"{vendor}-official-hotfix",
                    publisher=vendor_pub,
                    tier="primary",
                    url=str(hotfix_avail.get("source_url") or official_url),
                    title=f"Newer official hotfix {hf_ver} available after {version}",
                    excerpt=f"{hotfix_avail.get('channel') or 'Hotfix'} {hf_ver}",
                    defect_category="hotfix_pending",
                    polarity=ClaimPolarity.INTRODUCES_DEFECT,
                    severity_weight=0.68,
                    published_at=hotfix_avail.get("release_date") or rel_date,
                )
            )

        # 3. External technical evidence documents & corroboration agreements
        for agreement in (driver_info.get("verification", {}).get("agreements") or [])[:12]:
            pub = str(agreement.get("publisher") or agreement.get("source_name") or "").strip()
            tier = str(agreement.get("tier") or "specialist").lower()
            if not pub or tier in {"primary", "community", "social"}:
                continue
            url = str(agreement.get("url") or "")
            title = str(agreement.get("title") or f"{pub} {version}")
            # Check if the corroborating article headline actually reports a defect!
            defect_found = cls._classify_document_defect(title, "")
            if defect_found is None:
                claims.append(
                    EvidenceClaim(
                        claim_hash=cls._make_hash(vendor, version, pub, "corroboration", url or title),
                        vendor=vendor,
                        version=version,
                        source_id=pub.casefold(),
                        publisher=pub,
                        tier=tier,
                        url=url,
                        title=title[:240],
                        excerpt=title[:240],
                        defect_category="none",
                        polarity=ClaimPolarity.RELEASE_CONFIRMATION,
                        severity_weight=0.0,
                        published_at=agreement.get("published_at"),
                    )
                )

        candidate_docs: list[dict[str, Any]] = []
        for doc in technical_docs:
            if str(doc.get("tier") or "").lower() == "primary" and str(doc.get("title") or "").startswith("Notas oficiais"):
                # Already parsed cleanly from structured_notes above; also scan raw notes for catastrophic recalls/bootloops
                cat_hit = cls._classify_primary_catastrophic(str(doc.get("summary") or ""))
                if cat_hit:
                    cat, weight, clause = cat_hit
                    claims.append(
                        EvidenceClaim(
                            claim_hash=cls._make_hash(vendor, version, vendor_pub, f"primary_{cat}", clause[:100]),
                            vendor=vendor,
                            version=version,
                            source_id=f"{vendor}-official-raw",
                            publisher=vendor_pub,
                            tier="primary",
                            url=str(doc.get("url") or official_url),
                            title=f"{vendor_pub} {version} Official Advisory",
                            excerpt=clause[:320],
                            defect_category=cat,
                            polarity=ClaimPolarity.INTRODUCES_DEFECT,
                            severity_weight=weight,
                            published_at=doc.get("published_at") or rel_date,
                        )
                    )
                continue
            if str(doc.get("title") or "").startswith("Hotfix oficial mais recente"):
                continue
            candidate_docs.append(doc)

        for alert in security_alerts:
            alert_vendors = [str(v).lower() for v in (alert.get("vendors") or [])]
            if alert_vendors and vendor not in alert_vendors:
                continue
            candidate_docs.append({
                "title": alert.get("title"),
                "summary": alert.get("summary") or "",
                "url": alert.get("link"),
                "publisher": alert.get("publisher") or alert.get("source"),
                "tier": alert.get("tier") or ("authority" if "cisa" in str(alert.get("source") or "").lower() else "established"),
                "published_at": alert.get("published_at"),
            })

        seen_hashes = {c.claim_hash for c in claims}
        for doc in candidate_docs:
            pub = str(doc.get("publisher") or doc.get("source_name") or "Unknown").strip()
            tier = str(doc.get("tier") or "specialist").strip().lower()
            if tier in {"community", "social"}:
                continue
            url = str(doc.get("url") or "").strip()
            title = str(doc.get("title") or "").strip()
            summary = str(doc.get("summary") or doc.get("excerpt") or "").strip()
            if not title and not summary:
                continue

            admitted, reason = domain_spec.is_satisfied_by(doc)
            if not admitted:
                q_hash = cls._make_hash(vendor, version, pub, "quarantined", url or title)
                if q_hash not in seen_hashes:
                    seen_hashes.add(q_hash)
                    claims.append(
                        EvidenceClaim(
                            claim_hash=q_hash,
                            vendor=vendor,
                            version=version,
                            source_id=str(doc.get("source_id") or pub.casefold()),
                            publisher=pub,
                            tier=tier,
                            url=url,
                            title=title[:240],
                            excerpt=summary[:260],
                            defect_category="none",
                            polarity=ClaimPolarity.AMBIENT_CONTEXT,
                            severity_weight=0.0,
                            published_at=doc.get("published_at"),
                            status="quarantined",
                            quarantine_reason=reason,
                        )
                    )
                continue

            classified = cls._classify_document_defect(title, summary)
            if classified is None:
                continue
            cat, polarity, weight, span = classified
            # Versionless ambient CVE alerts that do not mention this specific release are tracked as ambient context,
            # not falsely blamed as a regression introduced by this driver/KB.
            explicitly_mentions_ver = version.lower() in f"{title} {summary}".lower() or (
                version.startswith("32.0.") and version.removeprefix("32.0.").lower() in f"{title} {summary}".lower()
            )
            if not explicitly_mentions_ver and re.search(r"\bcve-\d{4}-\d+\b", f"{title} {summary}", re.I):
                polarity = ClaimPolarity.AMBIENT_CONTEXT
                weight = 0.0

            c_hash = cls._make_hash(vendor, version, pub, cat, polarity.value, url or title)
            if c_hash in seen_hashes:
                continue
            seen_hashes.add(c_hash)
            claims.append(
                EvidenceClaim(
                    claim_hash=c_hash,
                    vendor=vendor,
                    version=version,
                    source_id=str(doc.get("source_id") or pub.casefold()),
                    publisher=pub,
                    tier=tier,
                    url=url,
                    title=title[:240],
                    excerpt=span[:320],
                    defect_category=cat,
                    polarity=polarity,
                    severity_weight=weight,
                    published_at=doc.get("published_at"),
                    status="admitted",
                )
            )

        return claims

    @staticmethod
    def _classify_primary_catastrophic(raw_notes: str) -> tuple[str, float, str] | None:
        if not raw_notes:
            return None
        # Only inspect Known Issues / Open Issues / Important notes sections if headers exist
        lower = raw_notes.lower()
        start = 0
        for marker in ("known issues", "open issues", "problemas conhecidos", "known issue"):
            idx = lower.find(marker)
            if idx != -1:
                start = idx
                break
        else:
            # Avoid scanning 'Fixed Issues' paragraphs in raw unstructured text
            return None
        window = raw_notes[start : start + 4500]
        stop_match = _NOTES_FOOTER_STOP_RE.search(window)
        if stop_match:
            window = window[: stop_match.start()]
        for clause in _CLAUSE_BOUNDARY_RE.split(window):
            clean = clause.strip()
            if not clean or _MITIGATION_CUE_RE.search(clean) or _LEGAL_WARRANTY_BOILERPLATE_RE.search(clean):
                continue
            for cat, weight, rx in _TAXONOMY_RULES[:4]:
                if not rx.search(clean):
                    continue
                if cat == "system_crash" and _LOCALIZED_GAME_KNOWN_ISSUE_RE.search(clean) and not _OS_OR_BOOT_CRITICAL_CRASH_RE.search(clean):
                    continue
                return cat, weight, clean
        return None

    @staticmethod
    def _classify_document_defect(title: str, summary: str) -> tuple[str, ClaimPolarity, float, str] | None:
        combined = f"{title}. {summary}".strip()
        clauses = [c.strip() for c in _CLAUSE_BOUNDARY_RE.split(combined) if c and c.strip()]
        best_unmitigated: tuple[str, float, str] | None = None
        any_mitigated: tuple[str, str] | None = None

        for clause in clauses:
            is_mitigated = bool(_MITIGATION_CUE_RE.search(clause))
            for cat, weight, rx in _TAXONOMY_RULES:
                if rx.search(clause):
                    if not is_mitigated:
                        if best_unmitigated is None or weight > best_unmitigated[1]:
                            best_unmitigated = (cat, weight, clause)
                    elif any_mitigated is None:
                        any_mitigated = (cat, clause)

        if best_unmitigated is not None:
            cat, weight, span = best_unmitigated
            return cat, ClaimPolarity.INTRODUCES_DEFECT, weight, span
        if any_mitigated is not None:
            cat, span = any_mitigated
            return cat, ClaimPolarity.FIXES_DEFECT, 0.20, span
        return None
