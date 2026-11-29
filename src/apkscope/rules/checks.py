from __future__ import annotations

from ..models import AppInfo, Finding

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS", "android.permission.READ_SMS", "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.CAMERA", "android.permission.READ_EXTERNAL_STORAGE",
}


def _finding(rule_id: str, title: str, severity: str, confidence: str, evidence: str, rationale: str, remediation: str) -> Finding:
    return Finding(rule_id, title, severity, confidence, evidence, rationale, remediation)


def run_rules(app: AppInfo, text_indicators: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for component in app.components:
        if component.exported is True and not component.permission:
            findings.append(_finding("APK-MANIFEST-001", "Exported component without declared permission", "high", "medium", f"{component.kind} {component.name}", "Another application may be able to reach this exported component without the component declaring a permission.", "Set android:exported=\"false\" when external access is not required, or protect it with an appropriate permission."))
    if app.debuggable:
        findings.append(_finding("APK-MANIFEST-002", "Debuggable application flag is enabled", "medium", "high", "application android:debuggable=\"true\"", "A debuggable release can expose debugging capabilities that should normally be disabled in production builds.", "Disable debuggable mode in release builds and verify the signed release artifact."))
    if app.allow_backup is True:
        findings.append(_finding("APK-MANIFEST-003", "Application backup is enabled", "low", "medium", "application android:allowBackup=\"true\"", "Backup behaviour may expose application data depending on the device, OS version, and backup configuration.", "Review whether backup is appropriate and use explicit backup rules for sensitive data."))
    if app.uses_cleartext is True:
        findings.append(_finding("APK-NETWORK-001", "Cleartext traffic is allowed", "medium", "high", "application android:usesCleartextTraffic=\"true\"", "HTTP traffic may be sent without transport encryption unless a narrower network policy overrides this setting.", "Prefer HTTPS and define a narrow network security configuration for documented exceptions."))
    if app.network_security_config:
        findings.append(_finding("APK-NETWORK-002", "Custom network security configuration is present", "info", "high", app.network_security_config, "Custom trust anchors or cleartext exceptions require review because their security depends on the referenced XML policy.", "Inspect the network security configuration and keep trust anchors and cleartext exceptions narrowly scoped."))
    for permission in sorted(set(app.permissions) & DANGEROUS_PERMISSIONS):
        findings.append(_finding("APK-PERM-001", "Dangerous permission is declared", "low", "high", permission, "The permission grants access to sensitive device or user data and should have a clear product justification.", "Request only permissions that are necessary, explain their use, and review runtime permission handling."))
    if app.certificate_files:
        findings.append(_finding("APK-SIGN-001", "APK signing metadata is present", "info", "high", ", ".join(app.certificate_files), "The archive contains signing metadata, but presence alone does not verify certificate trust, expiry, or signature validity.", "Verify the signature with Android build tools and review certificate ownership and rotation policy."))
    if app.dex_files:
        findings.append(_finding("APK-DEX-001", "DEX bytecode is packaged", "info", "high", ", ".join(app.dex_files), "DEX files contain application bytecode and should be included in a deeper code and secret review when the APK is authorized for testing.", "Review exported APIs, hardcoded secrets, and sensitive operations with a dedicated DEX tool."))
    if app.native_libraries:
        findings.append(_finding("APK-NATIVE-001", "Native libraries are packaged", "low", "high", ", ".join(app.native_libraries), "Native code is outside this lightweight scanner's semantic analysis and can contain additional attack surface.", "Review native libraries, architectures, symbols, and memory-safety posture with authorized reverse-engineering tools."))
    for warning in app.archive_warnings:
        findings.append(_finding("APK-ARCHIVE-001", "Suspicious archive characteristic", "medium", "high", warning, "Unusual paths or compression ratios can indicate malformed input or resource-exhaustion risk in automated pipelines.", "Reject or isolate suspicious archives and enforce file, entry, and decompression limits."))
    for indicator in text_indicators:
        findings.append(_finding("APK-CODE-001", "Potentially sensitive text indicator found", "medium", "low", indicator, "A packaged text file contains a URL or credential-like assignment. This may be harmless configuration or may expose an endpoint or secret.", "Review the exact file and remove real secrets from the APK; use a server-side secret or secure provisioning design."))
    return findings
