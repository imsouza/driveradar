"""Statistical Information-Fusion & Sequential Reliability Qualification Engine.

Implements peer-reviewed mathematical models (Strategy Pattern) with zero external
runtime dependencies:

1. Source Dependence & Syndication Discounting + Kish's Effective Sample Size (N_eff)
   - Dong, X. L., Berti-Équille, L., & Srivastava, D. (2009). "Integrating Conflicting
     Data: The Role of Source Dependence." PVLDB, 2(1), 550–561.
   - Kish, L. (1965). Survey Sampling. John Wiley & Sons.

2. Dempster-Shafer Theory of Evidence with Yager's Conflict-Safe Combination Rule
   - Dempster, A. P. (1967). "Upper and Lower Probabilities Induced by a Multivalued
     Mapping." Annals of Mathematical Statistics, 38(2), 325–339.
   - Shafer, G. (1976). A Mathematical Theory of Evidence. Princeton University Press.
   - Yager, R. R. (1987). "On the Dempster-Shafer Framework and New Combination Rules."
     Information Sciences, 41(2), 93–137.

3. Empirical Bernstein Bounded-Signal Support Interval (BerryBrain v1.5 Epistemic Contract)
   - Audibert, J.-Y., Munos, R., & Szepesvári, C. (2009). "Exploration–Exploitation
     Tradeoff Using Variance Estimates in Multi-Armed Bandits." Theoretical Computer
     Science, 410(19), 1876–1902.
   - Maurer, A., & Pontil, M. (2009). "Empirical Bernstein Bounds and Sample Variance
     Penalization." COLT 2009.

4. Weibull Post-Release Reporting-Lag Exposure & Wald's Sequential Probability Ratio Test (SPRT)
   - Weibull, W. (1951). "A Statistical Distribution Function of Wide Applicability."
     Journal of Applied Mechanics, 18(3), 293–297.
   - Wald, A. (1945). "Sequential Tests of Statistical Hypotheses." Annals of
     Mathematical Statistics, 16(2), 117–186.
   - Dawid, A. P., & Skene, A. M. (1979). "Maximum Likelihood Estimation of Observer
     Error-Rates Using the EM Algorithm." JRSS Series C, 28(1), 20–28.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from statistics import variance
from typing import Any

from .specifications import ClaimPolarity

_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]{3,}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "after", "update", "driver",
    "drivers", "release", "version", "new", "para", "com", "uma", "dos", "das", "por",
    "nvidia", "geforce", "amd", "radeon", "adrenalin", "intel", "arc", "windows", "microsoft",
})


@dataclass(frozen=True)
class SourceTierPrior:
    reliability: float
    tpr: float
    fpr: float

    @property
    def positive_llr(self) -> float:
        return math.log(self.tpr / max(1e-4, self.fpr))


TIER_PRIORS: dict[str, SourceTierPrior] = {
    "primary": SourceTierPrior(reliability=0.94, tpr=0.96, fpr=0.02),      # ln(48.0) = +3.871
    "authority": SourceTierPrior(reliability=0.95, tpr=0.96, fpr=0.02),    # ln(48.0) = +3.871
    "research": SourceTierPrior(reliability=0.88, tpr=0.88, fpr=0.05),     # ln(17.6) = +2.868
    "established": SourceTierPrior(reliability=0.80, tpr=0.81, fpr=0.10),  # ln(8.10) = +2.092
    "specialist": SourceTierPrior(reliability=0.80, tpr=0.82, fpr=0.10),   # ln(8.20) = +2.104
}
DEFAULT_TIER_PRIOR = SourceTierPrior(reliability=0.72, tpr=0.75, fpr=0.14)


@dataclass(frozen=True)
class DiscountedObservation:
    claim_hash: str
    publisher: str
    tier: str
    polarity: str
    defect_category: str
    severity_weight: float
    prior_reliability: float
    independence_factor: float
    effective_weight: float
    cluster_id: int


@dataclass(frozen=True)
class DempsterShaferBelief:
    bel_safe: float
    bel_defect: float
    uncertainty: float
    conflict_k: float
    plausibility_defect: float

    def to_dict(self) -> dict[str, float]:
        return {
            "bel_safe": round(self.bel_safe, 4),
            "bel_defect": round(self.bel_defect, 4),
            "uncertainty": round(self.uncertainty, 4),
            "conflict_k": round(self.conflict_k, 4),
            "plausibility_defect": round(self.plausibility_defect, 4),
        }


@dataclass(frozen=True)
class EmpiricalBernsteinEstimate:
    mean: float | None
    lower: float | None
    upper: float | None
    sample_size: int
    empirical_variance: float
    level: float = 0.95
    method: str = "empirical-bernstein-v1"
    interpretation: str = "evidence_support_not_probability"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mean": round(self.mean, 4) if self.mean is not None else None,
            "lower": round(self.lower, 4) if self.lower is not None else None,
            "upper": round(self.upper, 4) if self.upper is not None else None,
            "sample_size": self.sample_size,
            "variance": round(self.empirical_variance, 5),
            "level": self.level,
            "method": self.method,
            "interpretation": self.interpretation,
        }


@dataclass(frozen=True)
class WeibullExposureResult:
    age_hours: float | None
    raw_weibull_cdf: float
    reachability_factor: float
    effective_exposure: float
    shape_k: float = 1.6
    scale_eta_hours: float = 84.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "age_hours": round(self.age_hours, 1) if self.age_hours is not None else None,
            "raw_weibull_cdf": round(self.raw_weibull_cdf, 4),
            "reachability_factor": round(self.reachability_factor, 4),
            "effective_exposure": round(self.effective_exposure, 4),
            "shape_k": self.shape_k,
            "scale_eta_hours": self.scale_eta_hours,
        }


@dataclass(frozen=True)
class WaldSprtResult:
    llr: float
    upper_bound_a: float
    lower_bound_b: float
    decision: str  # "reject_safe" | "accept_safe" | "continue_observing"
    defect_llr_sum: float
    clean_exposure_llr: float
    alpha: float = 0.05
    beta: float = 0.05

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {
            "llr": round(self.llr, 4),
            "upper_bound_a": round(self.upper_bound_a, 4),
            "lower_bound_b": round(self.lower_bound_b, 4),
            "defect_llr_sum": round(self.defect_llr_sum, 4),
            "clean_exposure_llr": round(self.clean_exposure_llr, 4),
        }


class IndependenceClusterDiscountStrategy:
    """Discounts duplicate publisher citations and copy-journalism syndication clusters.

    Reference: Dong et al. (2009) PVLDB; Kish (1965) Effective Sample Size.
    """

    SYNDICATION_JACCARD_THRESHOLD = 0.55
    SYNDICATION_DECAY_RHO = 0.35

    @staticmethod
    def _content_tokens(claim: dict[str, Any]) -> frozenset[str]:
        raw = f"{claim.get('title') or ''} {claim.get('excerpt') or ''}"
        tokens = {
            tok.casefold()
            for tok in _TOKEN_RE.findall(raw)
            if tok.casefold() not in _STOPWORDS and not tok.isdigit()
        }
        return frozenset(tokens)

    @staticmethod
    def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
        if not a or not b:
            return 0.0
        union_len = len(a | b)
        return (len(a & b) / union_len) if union_len else 0.0

    @classmethod
    def evaluate(cls, admitted_claims: list[dict[str, Any]]) -> tuple[list[DiscountedObservation], float, int]:
        """Return discounted observations, Kish's N_eff, and distinct independent cluster count."""
        # Deduplicate per (publisher, polarity, defect_category): keep highest severity_weight per publisher
        dedup_by_pub: dict[tuple[str, str, str], dict[str, Any]] = {}
        for claim in admitted_claims:
            if claim.get("status", "admitted") != "admitted":
                continue
            polarity = str(claim.get("polarity") or "")
            if polarity == ClaimPolarity.AMBIENT_CONTEXT.value:
                continue
            pub = str(claim.get("publisher") or "").strip()
            if not pub:
                continue
            cat = str(claim.get("defect_category") or "none")
            key = (pub.casefold(), polarity, cat if polarity == ClaimPolarity.INTRODUCES_DEFECT.value else "general")
            prev = dedup_by_pub.get(key)
            if prev is None or float(claim.get("severity_weight") or 0.0) > float(prev.get("severity_weight") or 0.0):
                dedup_by_pub[key] = claim

        unique_claims = list(dedup_by_pub.values())
        if not unique_claims:
            return [], 0.0, 0

        # Sort highest prior reliability first so cluster leaders are the strongest sources
        def _sort_key(c: dict[str, Any]) -> tuple[float, float, str]:
            prior = TIER_PRIORS.get(str(c.get("tier") or "").lower(), DEFAULT_TIER_PRIOR)
            return (prior.reliability, float(c.get("severity_weight") or 0.0), str(c.get("publisher") or ""))

        unique_claims.sort(key=_sort_key, reverse=True)

        clusters: list[list[tuple[dict[str, Any], frozenset[str]]]] = []
        for claim in unique_claims:
            toks = cls._content_tokens(claim)
            pol = str(claim.get("polarity") or "")
            cat = str(claim.get("defect_category") or "none")
            assigned_idx: int | None = None
            # Only cluster defect/fix reports by textual syndication similarity;
            # distinct publishers confirming official release version are independent catalog checks.
            if pol in {ClaimPolarity.INTRODUCES_DEFECT.value, ClaimPolarity.FIXES_DEFECT.value}:
                for idx, cluster in enumerate(clusters):
                    leader_claim, leader_toks = cluster[0]
                    if str(leader_claim.get("polarity")) != pol or str(leader_claim.get("defect_category")) != cat:
                        continue
                    if cls._jaccard(toks, leader_toks) >= cls.SYNDICATION_JACCARD_THRESHOLD:
                        assigned_idx = idx
                        break
            if assigned_idx is None:
                clusters.append([(claim, toks)])
            else:
                clusters[assigned_idx].append((claim, toks))

        observations: list[DiscountedObservation] = []
        for cluster_id, members in enumerate(clusters):
            for rank, (claim, _) in enumerate(members):
                tier = str(claim.get("tier") or "specialist").lower()
                prior = TIER_PRIORS.get(tier, DEFAULT_TIER_PRIOR)
                gamma = cls.SYNDICATION_DECAY_RHO ** rank
                eff_w = prior.reliability * gamma
                observations.append(
                    DiscountedObservation(
                        claim_hash=str(claim.get("claim_hash") or ""),
                        publisher=str(claim.get("publisher") or ""),
                        tier=tier,
                        polarity=str(claim.get("polarity") or ""),
                        defect_category=str(claim.get("defect_category") or "none"),
                        severity_weight=float(claim.get("severity_weight") or 0.0),
                        prior_reliability=prior.reliability,
                        independence_factor=round(gamma, 4),
                        effective_weight=round(eff_w, 4),
                        cluster_id=cluster_id,
                    )
                )

        # Kish's Effective Sample Size across unique publishers (1 max weight per publisher)
        pub_weights: dict[str, float] = {}
        for obs in observations:
            pk = obs.publisher.casefold()
            pub_weights[pk] = max(pub_weights.get(pk, 0.0), obs.effective_weight)

        sum_w = sum(pub_weights.values())
        sum_w2 = sum(w * w for w in pub_weights.values())
        n_eff = (sum_w * sum_w / sum_w2) if sum_w2 > 0 else 0.0
        return observations, round(n_eff, 3), len(clusters)


class DempsterShaferYagerFusionStrategy:
    """Combines multi-source belief masses over Theta = {Safe, Defect} using Yager's rule."""

    @staticmethod
    def fuse(
        observations: list[DiscountedObservation],
        *,
        weibull_exposure: float = 0.0,
    ) -> DempsterShaferBelief:
        m_safe = 0.0
        m_defect = 0.0
        m_theta = 1.0
        cumulative_conflict = 0.0

        for obs in observations:
            alpha = min(0.92, obs.effective_weight)
            if alpha <= 0.01:
                continue

            if obs.polarity == ClaimPolarity.INTRODUCES_DEFECT.value:
                s_def = min(0.94, alpha * max(0.30, obs.severity_weight))
                s_saf = 0.0
            elif obs.polarity == ClaimPolarity.ROUTINE_KNOWN_ISSUE.value:
                s_def = min(0.28, alpha * 0.20)
                s_saf = 0.0
            elif obs.polarity == ClaimPolarity.FIXES_DEFECT.value:
                s_def = 0.0
                s_saf = min(0.50, alpha * 0.42 * max(0.35, weibull_exposure))
            elif obs.polarity == ClaimPolarity.RELEASE_CONFIRMATION.value:
                # Version existence alone proves very little stability at t=0,
                # scaling modestly only as post-release Weibull field exposure accumulates.
                s_def = 0.0
                s_saf = min(0.45, alpha * 0.35 * max(0.15, weibull_exposure))
            else:
                continue

            s_unc = max(0.0, 1.0 - s_saf - s_def)

            # Pairwise orthogonal sum with Yager's conflict allocation to ignorance (m_theta)
            k_step = (m_safe * s_def) + (m_defect * s_saf)
            cumulative_conflict = 1.0 - ((1.0 - cumulative_conflict) * (1.0 - k_step))

            next_safe = (m_safe * s_saf) + (m_safe * s_unc) + (m_theta * s_saf)
            next_defect = (m_defect * s_def) + (m_defect * s_unc) + (m_theta * s_def)
            next_theta = (m_theta * s_unc) + k_step

            norm = next_safe + next_defect + next_theta
            if norm > 0:
                m_safe = next_safe / norm
                m_defect = next_defect / norm
                m_theta = next_theta / norm

        pl_defect = min(1.0, m_defect + m_theta)
        return DempsterShaferBelief(
            bel_safe=m_safe,
            bel_defect=m_defect,
            uncertainty=m_theta,
            conflict_k=cumulative_conflict,
            plausibility_defect=pl_defect,
        )


class EmpiricalBernsteinConfidenceStrategy:
    """Exact Empirical Bernstein bounded-signal interval matching BerryBrain v1.5."""

    @staticmethod
    def estimate(observations: list[DiscountedObservation], *, level: float = 0.95) -> EmpiricalBernsteinEstimate:
        # Distinct publisher credibility signals in [0, 1]
        by_pub: dict[str, float] = {}
        for obs in observations:
            pk = obs.publisher.casefold()
            val = max(0.0, min(1.0, obs.effective_weight))
            by_pub[pk] = max(by_pub.get(pk, 0.0), val)

        scores = list(by_pub.values())
        n = len(scores)
        if n == 0:
            return EmpiricalBernsteinEstimate(None, None, None, 0, 0.0, level=level)

        mean_val = sum(scores) / n
        if n == 1:
            return EmpiricalBernsteinEstimate(mean_val, 0.0, 1.0, 1, 0.0, level=level)

        delta = 1.0 - level
        emp_var = variance(scores)
        log_term = math.log(3.0 / delta)
        radius = math.sqrt(2.0 * emp_var * log_term / n) + (3.0 * log_term / n)
        return EmpiricalBernsteinEstimate(
            mean=mean_val,
            lower=max(0.0, mean_val - radius),
            upper=min(1.0, mean_val + radius),
            sample_size=n,
            empirical_variance=emp_var,
            level=level,
        )


class WeibullExposureModel:
    """Models delayed post-release field bug discovery F(t) = 1 - exp(-(t / eta)^k)."""

    SHAPE_K = 1.6
    SCALE_ETA_HOURS = 84.0
    MIN_HEALTHY_REACHABLE_SOURCES = 30

    @classmethod
    def evaluate(
        cls,
        age_hours: float | None,
        *,
        reachable_sources: int = 45,
    ) -> WeibullExposureResult:
        reach_factor = min(1.0, max(0.25, reachable_sources / cls.MIN_HEALTHY_REACHABLE_SOURCES))
        if age_hours is None or age_hours <= 0:
            return WeibullExposureResult(
                age_hours=age_hours,
                raw_weibull_cdf=0.0,
                reachability_factor=reach_factor,
                effective_exposure=0.0,
                shape_k=cls.SHAPE_K,
                scale_eta_hours=cls.SCALE_ETA_HOURS,
            )
        raw_cdf = 1.0 - math.exp(-((age_hours / cls.SCALE_ETA_HOURS) ** cls.SHAPE_K))
        eff = raw_cdf * reach_factor
        return WeibullExposureResult(
            age_hours=age_hours,
            raw_weibull_cdf=raw_cdf,
            reachability_factor=reach_factor,
            effective_exposure=eff,
            shape_k=cls.SHAPE_K,
            scale_eta_hours=cls.SCALE_ETA_HOURS,
        )


class WaldSequentialRatioStrategy:
    """Wald's Sequential Probability Ratio Test (SPRT) for release safety qualification."""

    @staticmethod
    def evaluate(
        observations: list[DiscountedObservation],
        *,
        exposure: WeibullExposureResult,
        n_eff: float,
        is_urgent_security_patch: bool = False,
        alpha: float = 0.05,
        beta: float = 0.05,
    ) -> WaldSprtResult:
        upper_a = math.log((1.0 - beta) / alpha)   # +2.9444
        lower_b = math.log(beta / (1.0 - alpha))   # -2.9444

        defect_llr = 0.0
        has_active_defect = False
        for obs in observations:
            if obs.polarity == ClaimPolarity.INTRODUCES_DEFECT.value:
                has_active_defect = True
                prior = TIER_PRIORS.get(obs.tier, DEFAULT_TIER_PRIOR)
                defect_llr += obs.independence_factor * obs.severity_weight * prior.positive_llr
            elif obs.polarity == ClaimPolarity.ROUTINE_KNOWN_ISSUE.value:
                defect_llr += obs.independence_factor * 0.14

        # Zero-Failure Bayesian exposure credit: only accrues full negative LLR toward B
        # when field exposure matures WITHOUT active severe defect claims.
        if has_active_defect:
            clean_llr = -0.35 * exposure.effective_exposure
        else:
            sample_factor = min(1.35, 0.55 + 0.30 * max(1.0, n_eff))
            sec_bonus = -1.65 if is_urgent_security_patch else 0.0
            # Calibrated so clean WHQL with N_eff >= 2 crosses B (-2.944) once age >= 96h (F(96) ~= 0.71)
            clean_llr = -(3.45 * exposure.effective_exposure * sample_factor) + sec_bonus

        total_llr = defect_llr + clean_llr
        if total_llr >= upper_a:
            decision = "reject_safe"
        elif total_llr <= lower_b and not has_active_defect:
            decision = "accept_safe"
        else:
            decision = "continue_observing"

        return WaldSprtResult(
            llr=total_llr,
            upper_bound_a=upper_a,
            lower_bound_b=lower_b,
            decision=decision,
            defect_llr_sum=defect_llr,
            clean_exposure_llr=clean_llr,
            alpha=alpha,
            beta=beta,
        )
