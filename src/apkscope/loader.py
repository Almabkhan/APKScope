from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .binaryxml import BinaryXmlError
from .binaryxml import parse as parse_binary_xml
from .models import AppInfo, Component

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
TEXT_EXTENSIONS = (".xml", ".json", ".txt", ".properties", ".js", ".html", ".smali")
URL_RE = re.compile(rb"https?://[^\s\"']+")
SECRET_RE = re.compile(rb"(?i)(api[_-]?key|secret|password|token)\s*[:=]")
MAX_ARCHIVE_ENTRIES = 10_000
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_ENTRY_BYTES = 128 * 1024 * 1024


def sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _attr(element: ET.Element, name: str) -> str | None:
    return element.attrib.get(ANDROID_NS + name) or element.attrib.get(name)


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.lower() in {"true", "1"}


def _component_exported(element: ET.Element) -> bool | None:
    value = _attr(element, "exported")
    return _bool(value) if value is not None else None


def _manifest_root(data: bytes) -> tuple[ET.Element, str]:
    try:
        return ET.fromstring(data), "parsed"
    except ET.ParseError:
        try:
            return parse_binary_xml(data), "parsed_binary"
        except BinaryXmlError:
            return ET.Element("manifest"), "binary_or_unreadable"


def _archive_warnings(infos: list[zipfile.ZipInfo]) -> list[str]:
    warnings: list[str] = []
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise ValueError(f"APK contains too many archive entries (limit: {MAX_ARCHIVE_ENTRIES})")
    total = sum(info.file_size for info in infos)
    if total > MAX_UNCOMPRESSED_BYTES:
        raise ValueError("APK uncompressed size exceeds the safety limit")
    for info in infos:
        if info.file_size > MAX_ENTRY_BYTES:
            raise ValueError(f"APK entry exceeds the safety limit: {info.filename}")
        if info.filename.startswith("/") or ".." in Path(info.filename).parts:
            warnings.append(f"suspicious archive path: {info.filename}")
        if info.compress_size and info.file_size / info.compress_size > 1000:
            warnings.append(f"high compression ratio: {info.filename}")
    return warnings


def inspect_apk(path: str | Path) -> tuple[AppInfo, str, int]:
    path = Path(path)
    if not path.is_file() or path.suffix.lower() != ".apk":
        raise ValueError("input must be an existing .apk file")
    digest = sha256(path)
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        warnings = _archive_warnings(infos)
        names = tuple(info.filename for info in infos)
        try:
            manifest_bytes = archive.read("AndroidManifest.xml")
        except KeyError as exc:
            raise ValueError("APK does not contain AndroidManifest.xml") from exc
        root, manifest_status = _manifest_root(manifest_bytes)
        if manifest_status == "binary_or_unreadable":
            app = AppInfo("unknown", None, None, None, False, None, None, (), (), (), manifest_status,
                          archive_warnings=tuple(warnings))
            return app, digest, len(names)
        application = root.find("application")
        if application is None:
            raise ValueError("manifest does not contain an application element")
        components: list[Component] = []
        for kind in COMPONENT_TAGS:
            for element in application.findall(kind):
                components.append(Component(kind, _attr(element, "name") or "(unnamed)", _component_exported(element), _attr(element, "permission")))
        permissions = tuple(_attr(element, "name") or "" for element in root.findall("uses-permission") if _attr(element, "name"))
        config_ref = _attr(application, "networkSecurityConfig")
        config_name = None
        if config_ref:
            candidate = config_ref.split("/")[-1]
            matches = [name for name in names if name.endswith(f"res/xml/{candidate}.xml")]
            config_name = matches[0] if matches else config_ref
        return AppInfo(
            package_name=root.attrib.get("package", "unknown"), version_name=_attr(root, "versionName"),
            min_sdk=None, target_sdk=_attr(root, "targetSdkVersion"),
            debuggable=_bool(_attr(application, "debuggable")) is True,
            allow_backup=_bool(_attr(application, "allowBackup")), uses_cleartext=_bool(_attr(application, "usesCleartextTraffic")),
            permissions=permissions, components=tuple(components),
            text_files=tuple(name for name in names if name != "AndroidManifest.xml" and name.lower().endswith(TEXT_EXTENSIONS)),
            manifest_status=manifest_status,
            certificate_files=tuple(name for name in names if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))),
            dex_files=tuple(name for name in names if name.lower().endswith(".dex")),
            native_libraries=tuple(name for name in names if name.lower().endswith(".so")),
            network_security_config=config_name, archive_warnings=tuple(warnings),
        ), digest, len(names)


def read_text_indicators(path: str | Path, names: tuple[str, ...], max_files: int = 200, max_bytes: int = 512_000) -> list[str]:
    indicators: list[str] = []
    with zipfile.ZipFile(path) as archive:
        for name in names[:max_files]:
            info = archive.getinfo(name)
            if info.file_size > MAX_ENTRY_BYTES:
                continue
            data = archive.read(name)[:max_bytes]
            if URL_RE.search(data):
                indicators.append(f"URL-like string in {name}")
            if SECRET_RE.search(data):
                indicators.append(f"credential-like assignment in {name}")
    return indicators


def read_behavior_indicators(path: str | Path, names: tuple[str, ...], needles: tuple[str, ...], max_files: int = 200, max_bytes: int = 512_000) -> list[str]:
    matches: list[str] = []
    lowered_needles = tuple(needle.lower() for needle in needles)
    with zipfile.ZipFile(path) as archive:
        for name in names[:max_files]:
            info = archive.getinfo(name)
            if info.file_size > MAX_ENTRY_BYTES:
                continue
            text = archive.read(name)[:max_bytes].decode("utf-8", errors="ignore")
            for needle, lowered in zip(needles, lowered_needles):
                if lowered in text.lower():
                    matches.append(f"{needle} in {name}")
    return matches
