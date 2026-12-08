"""Authenticated DriveRadar API for internal/mobile clients."""

from __future__ import annotations

import hmac
import os

from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader

from radar_core.application.overview_service import OverviewProjector
from radar_core.domain.models import DomainValidationError
from radar_core.domain.release_key import ReleaseKey, UnknownVendorError, normalize_lang
from radar_core.infrastructure.http_security import (
    API_CSP,
    TrustedProxyIpExtractor,
    apply_security_headers,
)
from radar_core.infrastructure.rate_limiter import SlidingWindowRateLimiter
from service import DriveRadarService, localize_history_entry, localize_payload

app = FastAPI(title="DriveRadar API", version="4.0.0", docs_url=None, redoc_url=None)
service = DriveRadarService(use_shared_snapshot=True)
auth_limiter = SlidingWindowRateLimiter()
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

allowed_origins = [
    origin.strip()
    for origin in os.getenv("API_ALLOWED_ORIGINS", "https://optlabs.com.br").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["X-API-Key"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    return apply_security_headers(response, csp=API_CSP)


def require_api_key(request: Request, provided: str | None = Security(api_key_header)) -> str:
    configured = os.getenv("API_SECRET_KEY", "")
    if not configured:
        raise HTTPException(status_code=503, detail="API access is not configured")
    client_ip = TrustedProxyIpExtractor.extract(request)
    if not provided or not hmac.compare_digest(provided, configured):
        decision = auth_limiter.check(f"bad-apikey:{client_ip}", limit=10, window_seconds=60)
        if not decision.allowed:
            raise HTTPException(
                status_code=429,
                detail="Too many failed authentication attempts",
                headers={"Retry-After": str(decision.retry_after_seconds)},
            )
        raise HTTPException(status_code=403, detail="Invalid API key")
    return provided


@app.get("/health")
async def health():
    return {"status": "ok", "service": "driveradar-api"}


@app.get("/api/data")
async def get_data(lang: str | None = None, _: str = Depends(require_api_key)):
    payload = await service.get_data()
    return OverviewProjector.with_decisions(localize_payload(payload, normalize_lang(lang) if lang else None))


@app.get("/api/overview")
async def get_overview(lang: str | None = None, _: str = Depends(require_api_key)):
    payload = localize_payload(await service.get_data(), normalize_lang(lang))
    return OverviewProjector.overview(payload)


@app.get("/api/history/{vendor}/{version:path}")
async def get_history_entry(vendor: str, version: str, lang: str = "pt-BR", _: str = Depends(require_api_key)):
    try:
        key = ReleaseKey.parse(vendor, version)
    except UnknownVendorError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DomainValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    clean_lang = normalize_lang(lang)
    entry = await service.enrich_history_entry(key.vendor, key.version or "", lang=clean_lang)
    if not entry:
        raise HTTPException(status_code=404, detail="History version not found")
    return localize_history_entry(entry, clean_lang)
