import json

from apkscope.cli import create_fixture
from apkscope.loader import inspect_apk, read_text_indicators
from apkscope.reports.render import write_html, write_json, write_sarif
from apkscope.rules.checks import run_rules
from apkscope.triage import assess


def test_fixture_produces_expected_security_indicators(tmp_path):
    apk = tmp_path / "sample.apk"
    create_fixture(apk)
    app, digest, archive_files = inspect_apk(apk)
    findings = run_rules(app, read_text_indicators(apk, app.text_files))
    rule_ids = {finding.rule_id for finding in findings}
    assert app.package_name == "com.example.training"
    assert len(digest) == 64
    assert archive_files == 3
    assert {"APK-MANIFEST-001", "APK-MANIFEST-002", "APK-MANIFEST-003", "APK-NETWORK-001", "APK-PERM-001", "APK-CODE-001"} <= rule_ids


def test_reports_are_valid_and_html_escapes_finding_values(tmp_path):
    apk = tmp_path / "sample.apk"
    create_fixture(apk)
    app, digest, _archive_files = inspect_apk(apk)
    findings = run_rules(app, read_text_indicators(apk, app.text_files))
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    sarif_path = tmp_path / "report.sarif"
    write_json(json_path, {"application": app.to_dict(), "findings": [f.to_dict() for f in findings]})
    write_html(html_path, app, findings, digest)
    write_sarif(sarif_path, findings)
    assert json.loads(json_path.read_text())['application']['package_name'] == "com.example.training"
    assert "<script" not in html_path.read_text().lower()
    assert json.loads(sarif_path.read_text())["version"] == "2.1.0"


def test_non_apk_is_rejected(tmp_path):
    path = tmp_path / "not-an-apk.txt"
    path.write_text("hello")
    try:
        inspect_apk(path)
    except ValueError as error:
        assert "apk" in str(error).lower()
    else:
        raise AssertionError("expected invalid APK input to fail")


def test_static_inventory_and_safety_metadata_are_reported(tmp_path):
    apk = tmp_path / "sample.apk"
    create_fixture(apk)
    app, _digest, _archive_files = inspect_apk(apk)
    assert app.dex_files == ("classes.dex",)
    assert app.native_libraries == ()
    assert app.certificate_files == ()
    assert app.archive_warnings == ()


def test_malware_triage_is_explainable_and_capped():
    from apkscope.models import AppInfo

    app = AppInfo("com.example.test", "1", None, None, True, True, True,
                  ("android.permission.SEND_SMS", "android.permission.RECORD_AUDIO"), (), (), "parsed")
    result = assess(app, ["DexClassLoader in assets/classes.txt", "BOOT_COMPLETED in manifest"])
    assert result.category == "high-risk"
    assert 0 <= result.score <= 100
    assert result.indicators
    assert "not proof" in result.disclaimer
