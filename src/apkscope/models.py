from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SCHEMA_VERSION = "1.1"


@dataclass(frozen=True)
class Component:
    kind: str
    name: str
    exported: bool | None
    permission: str | None


@dataclass(frozen=True)
class AppInfo:
    package_name: str
    version_name: str | None
    min_sdk: str | None
    target_sdk: str | None
    debuggable: bool
    allow_backup: bool | None
    uses_cleartext: bool | None
    permissions: tuple[str, ...]
    components: tuple[Component, ...]
    text_files: tuple[str, ...]
    manifest_status: str
    certificate_files: tuple[str, ...] = ()
    dex_files: tuple[str, ...] = ()
    native_libraries: tuple[str, ...] = ()
    network_security_config: str | None = None
    archive_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    evidence: str
    rationale: str
    remediation: str
    manual_verification_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
