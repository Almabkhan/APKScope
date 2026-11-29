from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass

from .models import AppInfo

# These are intentionally transparent local rules, not a claim of comprehensive antivirus coverage.
LOCAL_SIGNATURES: tuple[tuple[str, str, int, str], ...] = (
    ("TRIAGE-DYNAMIC-001", "DexClassLoader", 18, "dynamic code loading indicator"),
    ("TRIAGE-SHELL-001", "Runtime.getRuntime().exec", 14, "shell execution indicator"),
    ("TRIAGE-SHELL-002", "ProcessBuilder", 10, "process execution indicator"),
    ("TRIAGE-ACCESS-001", "AccessibilityService", 18, "accessibility-service indicator"),
    ("TRIAGE-PERSIST-001", "BOOT_COMPLETED", 12, "boot persistence indicator"),
    ("TRIAGE-OBFUSCATION-001", "/assets/", 4, "packaged asset requiring manual review"),
)
TRIAGE_NEEDLES = tuple(item[1] for item in LOCAL_SIGNATURES if item[1] != "/assets/")

HIGH_RISK_PERMISSIONS = {
    "android.permission.SEND_SMS": (22, "can send SMS messages"),
    "android.permission.RECEIVE_SMS": (16, "can receive SMS messages"),
    "android.permission.READ_SMS": (14, "can read SMS messages"),
    "android.permission.RECORD_AUDIO": (12, "can record audio"),
    "android.permission.CAMERA": (8, "can access the camera"),
    "android.permission.ACCESS_FINE_LOCATION": (8, "can access precise location"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (20, "can request installation of other packages"),
    "android.permission.SYSTEM_ALERT_WINDOW": (18, "can draw over other applications"),
}


@dataclass(frozen=True)
class TriageIndicator:
    rule_id: str
    title: str
    evidence: str
    points: int
    rationale: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ThreatAssessment:
    score: int
    category: str
    confidence: str
    indicators: tuple[TriageIndicator, ...]
    disclaimer: str = "Heuristic triage is not proof of malware or safety; verify findings manually."

    def to_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "category": self.category,
            "confidence": self.confidence,
            "indicators": [item.to_dict() for item in self.indicators],
            "disclaimer": self.disclaimer,
        }


def _category(score: int) -> str:
    if score >= 60:
        return "high-risk"
    if score >= 30:
        return "suspicious"
    if score >= 10:
        return "low-risk"
    return "no-obvious-indicators"


def assess(app: AppInfo, text: Iterable[str] = ()) -> ThreatAssessment:
    indicators: list[TriageIndicator] = []
    for permission, (points, reason) in HIGH_RISK_PERMISSIONS.items():
        if permission in app.permissions:
            indicators.append(TriageIndicator("TRIAGE-PERM-001", "High-risk permission", permission, points, reason))
    component_text = " ".join(component.name for component in app.components)
    if any("BOOT_COMPLETED" in value for value in text) or "BOOT_COMPLETED" in component_text:
        indicators.append(TriageIndicator("TRIAGE-PERSIST-001", "Persistence indicator", "BOOT_COMPLETED", 12, "A boot receiver may allow an app to start after device reboot."))
    for value in text:
        lowered = value.lower()
        for rule_id, needle, points, title in LOCAL_SIGNATURES:
            if needle.lower() in lowered:
                indicators.append(TriageIndicator(rule_id, title, value, points, "A local signature matched text in the APK; inspect the surrounding code or resource."))
    if app.native_libraries:
        indicators.append(TriageIndicator("TRIAGE-NATIVE-001", "Native code present", ", ".join(app.native_libraries), 5, "Native code may hide behavior that this lightweight scanner does not disassemble."))
    if app.debuggable and app.uses_cleartext is True:
        indicators.append(TriageIndicator("TRIAGE-COMBINATION-001", "Risky configuration combination", "debuggable + cleartext traffic", 10, "The combination is inappropriate for many production builds and deserves review."))
    if len(indicators) >= 3:
        indicators.append(TriageIndicator("TRIAGE-COMBINATION-002", "Multiple independent indicators", str(len(indicators)), 8, "Several independent signals increase the need for manual malware analysis."))
    score = min(100, sum(item.points for item in indicators))
    confidence = "high" if score >= 60 and len(indicators) >= 3 else "medium" if indicators else "low"
    return ThreatAssessment(score, _category(score), confidence, tuple(indicators))
