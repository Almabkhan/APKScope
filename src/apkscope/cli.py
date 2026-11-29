from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

from .loader import inspect_apk, read_behavior_indicators, read_text_indicators
from .reports.render import (
    payload,
    terminal_lines,
    write_html,
    write_json,
    write_markdown,
    write_sarif,
)
from .rules.checks import run_rules
from .triage import TRIAGE_NEEDLES, assess

SAMPLE_MANIFEST = '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.training" android:versionName="1.0"><uses-permission android:name="android.permission.READ_CONTACTS"/><application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true"><activity android:name=".MainActivity" android:exported="true"/><activity android:name=".AdminActivity" android:exported="true"/><service android:name=".SyncService" android:exported="false"/></application></manifest>'''


def create_fixture(path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", SAMPLE_MANIFEST)
        archive.writestr("assets/config.txt", "api_key = demo-not-a-real-secret\nhttps://api.example.test/v1\n")
        archive.writestr("classes.dex", b"not executable in APKScope fixture")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="apkscope", description="Offline Android APK static security assessment")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan one local APK")
    scan.add_argument("apk")
    scan.add_argument("--format", choices=("text", "json", "markdown", "html", "sarif"), default="text")
    scan.add_argument("--output", help="report path; required for non-text formats")
    fixture = sub.add_parser("create-fixture", help="create a tiny synthetic APK for local tests")
    fixture.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    if args.command == "create-fixture":
        create_fixture(args.output)
        print(f"Created synthetic fixture: {args.output}")
        return 0
    app, digest, archive_files = inspect_apk(args.apk)
    text_indicators = read_text_indicators(args.apk, app.text_files)
    findings = run_rules(app, text_indicators)
    behavior_indicators = read_behavior_indicators(args.apk, app.text_files, TRIAGE_NEEDLES)
    assessment = assess(app, behavior_indicators)
    if args.format == "text":
        print(f"Package: {app.package_name}\nAPK SHA-256: {digest}\nFindings: {len(findings)}\nThreat triage: {assessment.category} ({assessment.score}/100)")
        for line in terminal_lines(findings):
            print(line)
        return 0
    if not args.output:
        parser.error("--output is required for json, markdown, html, and sarif reports")
    if args.format == "json":
        write_json(args.output, payload(app, findings, digest, archive_files, assessment))
    elif args.format == "markdown":
        write_markdown(args.output, app, findings, digest, assessment)
    elif args.format == "sarif":
        write_sarif(args.output, findings)
    else:
        write_html(args.output, app, findings, digest, assessment)
    print(f"Wrote {args.format} report: {args.output}")
    return 0
