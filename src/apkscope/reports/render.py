from __future__ import annotations

import html
import json
from pathlib import Path

from ..models import SCHEMA_VERSION, AppInfo, Finding
from ..triage import ThreatAssessment


def payload(app: AppInfo, findings: list[Finding], digest: str, archive_files: int, assessment: ThreatAssessment | None = None) -> dict:
    data = {"schema_version": SCHEMA_VERSION, "apk_sha256": digest, "archive_files": archive_files, "application": app.to_dict(), "findings": [f.to_dict() for f in findings]}
    if assessment is not None:
        data["threat_assessment"] = assessment.to_dict()
    return data


def write_json(path: str | Path, data: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_sarif(path: str | Path, findings: list[Finding]) -> None:
    """Write a small SARIF 2.1.0 document for security tooling workflows."""
    results = [{
        "ruleId": finding.rule_id,
        "level": "error" if finding.severity == "high" else "warning" if finding.severity == "medium" else "note",
        "message": {"text": f"{finding.title}: {finding.evidence}"},
        "properties": {"confidence": finding.confidence, "remediation": finding.remediation},
    } for finding in findings]
    data = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "APKScope", "version": "0.1.0"}}, "results": results}]}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_markdown(path: str | Path, app: AppInfo, findings: list[Finding], digest: str, assessment: ThreatAssessment | None = None) -> None:
    lines = ["# APKScope security assessment", "", f"- Package: `{app.package_name}`", f"- SHA-256: `{digest}`", f"- Findings: **{len(findings)}**"]
    if assessment is not None:
        lines.extend([f"- Threat triage: **{assessment.category}** ({assessment.score}/100)", "", "> This is heuristic triage, not proof of malware or safety."])
    lines.extend(["", "## Findings", ""])
    for finding in findings:
        lines.extend([f"### [{finding.severity.upper()}] {finding.title}", f"- Rule: `{finding.rule_id}`", f"- Confidence: **{finding.confidence}**", f"- Evidence: {finding.evidence}", f"- Why it matters: {finding.rationale}", f"- Remediation: {finding.remediation}", ""])
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_html(path: str | Path, app: AppInfo, findings: list[Finding], digest: str, assessment: ThreatAssessment | None = None) -> None:
    cards = "".join(f"<article><h2>[{html.escape(f.severity.upper())}] {html.escape(f.title)}</h2><p><b>Rule:</b> <code>{html.escape(f.rule_id)}</code> &middot; <b>Confidence:</b> {html.escape(f.confidence)}</p><p><b>Evidence:</b> {html.escape(f.evidence)}</p><p><b>Why it matters:</b> {html.escape(f.rationale)}</p><p><b>Remediation:</b> {html.escape(f.remediation)}</p></article>" for f in findings) or "<p>No indicators were produced. This is not proof that the APK is secure.</p>"
    triage = "" if assessment is None else f"<p><b>Threat triage:</b> {html.escape(assessment.category)} ({assessment.score}/100)</p>"
    document = f"<!doctype html><html><head><meta charset='utf-8'><title>APKScope report</title><style>body{{font:16px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;color:#18212b}}article{{border:1px solid #ccd6df;border-left:5px solid #3973ac;padding:1rem;margin:1rem 0}}code{{word-break:break-all}}.note{{background:#fff5cc;padding:1rem}}</style></head><body><h1>APKScope security assessment</h1><p class='note'>Static indicators and malware triage require human verification. No APK code was executed.</p><p><b>Package:</b> {html.escape(app.package_name)}<br><b>SHA-256:</b> <code>{html.escape(digest)}</code><br><b>Findings:</b> {len(findings)}</p>{triage}{cards}</body></html>"
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(document, encoding="utf-8")


def terminal_lines(findings: list[Finding]) -> list[str]:
    return [f"[{f.severity.upper()}] {f.rule_id} {f.title} | {f.evidence}" for f in findings]
