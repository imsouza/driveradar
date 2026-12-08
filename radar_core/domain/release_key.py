"""Validation of untrusted (vendor, version, lang) route parameters.

Shared by the public web app and the authenticated API so both enforce the exact same
allow-list rules (previously duplicated inline in each entrypoint).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import DomainValidationError

SUPPORTED_VENDORS = ("nvidia", "amd", "intel", "windows")
SUPPORTED_LANGS = ("pt-BR", "en", "es", "fr")
DEFAULT_LANG = "pt-BR"
_STRICT_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")


class UnknownVendorError(DomainValidationError):
    """Raised for vendors outside the supported allow-list (maps to HTTP 404)."""


@dataclass(frozen=True)
class ReleaseKey:
    vendor: str
    version: str | None = None

    @staticmethod
    def parse_vendor(raw: str | None) -> str:
        vendor = str(raw or "").strip().lower()
        if vendor not in SUPPORTED_VENDORS:
            raise UnknownVendorError("Vendor not found")
        return vendor

    @staticmethod
    def parse_version(raw: str | None) -> str:
        version = str(raw or "").strip()
        if not _STRICT_VERSION_RE.fullmatch(version) or ".." in version:
            raise DomainValidationError("Invalid version format")
        return version

    @classmethod
    def parse(cls, vendor: str | None, version: str | None = None) -> "ReleaseKey":
        clean_vendor = cls.parse_vendor(vendor)
        return cls(clean_vendor, cls.parse_version(version) if version is not None else None)


def normalize_lang(raw: str | None) -> str:
    lang = str(raw or "").strip()
    return lang if lang in SUPPORTED_LANGS else DEFAULT_LANG
