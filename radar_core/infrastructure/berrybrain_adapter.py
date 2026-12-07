"""Adapter + Circuit Breaker for BerryBrain Headless Cognitive Engine (REST API v1).

Follows the official BerryBrain Integration Contract (https://github.com/imsouza/berrybrain):
- Zero-redirect HTTP opener so `Authorization: Bearer` service tokens never leak across origins;
- Strict URL validation rejecting credentials, query strings, fragments, or `..` traversal;
- Optimistic concurrency control using `base_content_hash` on canonical Markdown Release Dossiers;
- Non-blocking Circuit Breaker so sidecar downtime never degrades DriveRadar latency.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

LOGGER = logging.getLogger(__name__)


class _NoRedirectsHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_optional_secret(env_name: str, default_path: str) -> str:
    direct = os.getenv(env_name, "").strip()
    if direct:
        return direct
    try:
        val = Path(os.getenv(f"{env_name}_FILE", default_path)).read_text(encoding="utf-8").strip()
        return "" if val.startswith("#") else val
    except OSError:
        return ""


class BerryBrainSidecarAdapter:
    """GoF Adapter + Circuit Breaker integrating DriveRadar with BerryBrain API v1."""

    FAILURE_THRESHOLD = 3
    COOLDOWN_SECONDS = 300.0

    def __init__(
        self,
        base_url: str | None = None,
        service_token: str | None = None,
        *,
        vault_folder: str = "driveradar",
        timeout: float = 6.0,
    ) -> None:
        raw_url = (base_url if base_url is not None else os.getenv("BERRYBRAIN_API_URL", "")).strip()
        self.token = (
            service_token
            if service_token is not None
            else _read_optional_secret("BERRYBRAIN_SERVICE_TOKEN", "/run/secrets/berrybrain_service_token")
        ).strip()
        self.vault_folder = vault_folder
        self.timeout = timeout
        self._opener = build_opener(_NoRedirectsHandler())
        self._lock = threading.Lock()
        self._failures = 0
        self._circuit_open_until = 0.0
        self._synced_hashes: dict[tuple[str, str], str] = {}
        self._note_paths: dict[tuple[str, str], tuple[str, str]] = {}
        self.base_url = self._validate_base_url(raw_url) if raw_url else ""

    @staticmethod
    def _validate_base_url(raw_url: str) -> str:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Invalid BerryBrain HTTP(S) base URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("BerryBrain base URL must not contain credentials, query, or fragment")
        return raw_url.rstrip("/")

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.token)

    def _is_circuit_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._circuit_open_until

    def _record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._circuit_open_until = 0.0

    def _record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.FAILURE_THRESHOLD:
                self._circuit_open_until = time.monotonic() + self.COOLDOWN_SECONDS

    def _request(
        self,
        method: str,
        endpoint: str,
        *,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        authenticated: bool = True,
    ) -> Any:
        if not self.base_url:
            raise RuntimeError("BerryBrain base_url not configured")
        if not endpoint.startswith("/") or endpoint.startswith("//") or ".." in endpoint.split("/"):
            raise ValueError("Invalid BerryBrain relative endpoint")

        url = self.base_url + endpoint
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                url += "?" + urlencode(clean)

        headers = {"Accept": "application/json"}
        if authenticated:
            if not self.token:
                raise RuntimeError("BerryBrain service token not configured")
            headers["Authorization"] = f"Bearer {self.token}"

        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        req = Request(url, data=data, headers=headers, method=method)
        with self._opener.open(req, timeout=self.timeout) as resp:
            body = resp.read()
            return json.loads(body) if body else None

    def probe_health(self) -> dict[str, Any]:
        if not self.base_url:
            return {"reachable": False, "reason": "unconfigured"}
        try:
            health = self._request("GET", "/health", authenticated=False)
            schema = (health or {}).get("schema") or {}
            return {
                "reachable": (health or {}).get("status") == "ok",
                "schema_version": schema.get("currentVersion"),
                "compatible": bool(schema.get("compatible")),
            }
        except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
            return {"reachable": False, "reason": type(exc).__name__}

    def sync_release_dossier(
        self,
        vendor: str,
        version: str,
        markdown: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        if not self.configured:
            return {"synced": False, "mode": "embedded_invariants_only"}
        if self._is_circuit_open():
            return {"synced": False, "mode": "circuit_open"}

        dossier_digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
        key = (vendor, version)
        with self._lock:
            if self._synced_hashes.get(key) == dossier_digest:
                return {"synced": True, "mode": "cached_unchanged"}
            known_note = self._note_paths.get(key)

        title = f"DriveRadar-{vendor.upper()}-{version}"
        try:
            if known_note is None:
                created = self._request(
                    "POST",
                    "/api/v1/notes",
                    payload={
                        "title": title,
                        "content": markdown,
                        "folder": self.vault_folder,
                    },
                )
                note_path = str((created or {}).get("path") or "")
                content_hash = str((created or {}).get("content_hash") or "")
            else:
                note_path, base_hash = known_note
                updated = self._request(
                    "PUT",
                    "/api/v1/notes/" + quote(note_path, safe="/"),
                    payload={
                        "content": markdown,
                        "base_content_hash": base_hash,
                    },
                )
                content_hash = str((updated or {}).get("content_hash") or "")

            self._record_success()
            with self._lock:
                self._synced_hashes[key] = dossier_digest
                if note_path and content_hash:
                    self._note_paths[key] = (note_path, content_hash)
            return {"synced": True, "mode": "sidecar_v1", "path": note_path, "metadata": metadata}
        except HTTPError as exc:
            if exc.code == 409 and known_note is not None:
                # Optimistic concurrency conflict: refresh remote content_hash without silent overwrite
                with self._lock:
                    self._note_paths.pop(key, None)
                return {"synced": False, "mode": "conflict_409_deferred"}
            self._record_failure()
            LOGGER.warning("BerryBrain sidecar HTTP %s during dossier sync for %s %s", exc.code, vendor, version)
            return {"synced": False, "mode": f"http_{exc.code}"}
        except (URLError, TimeoutError, ValueError, OSError) as exc:
            self._record_failure()
            LOGGER.debug("BerryBrain sidecar unreachable (%s)", type(exc).__name__)
            return {"synced": False, "mode": "unreachable"}

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "architecture_invariants": "berrybrain-5-invariants-v1.5",
            "confidence_contract": "empirical-bernstein-evidence-support",
            "sidecar_configured": self.configured,
            "circuit_open": self._is_circuit_open(),
            "synced_dossiers": len(self._synced_hashes),
        }
