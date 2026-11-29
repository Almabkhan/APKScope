APKScope

Offline Android APK security assessment and malware-triage toolkit

APKScope is a small, explainable Python tool for reviewing Android APK files locally. It reads the APK as an archive, inspects the manifest and selected packaged files, applies transparent security rules, and produces reports that a human reviewer can understand.

The project is designed for Android-security learning, developer checks, and authorized local analysis. APKScope does not install or execute an APK, connect to an Android device, upload files to a cloud service, or contact an online reputation database.


APKScope is a static-analysis and malware-triage tool. Its results are indicators that need manual verification. A low score does not prove that an APK is safe, and a high score does not prove that it is malware.

What APKScope checks

The current release can review:

•
exported activities, services, receivers, and providers without an obvious permission;

•
android:debuggable="true";

•
android:allowBackup="true";

•
android:usesCleartextTraffic="true";

•
selected sensitive and dangerous permissions;

•
URL-like strings and credential-like assignments in packaged text files;

•
common binary Android XML manifests;

•
APK SHA-256, archive size, package name, version, and file inventory;

•
signing-related files inside META-INF/;

•
DEX files and native .so libraries;

•
references to a network-security configuration;

•
suspicious archive paths and unusual compression ratios.

Every security finding includes a stable rule ID, severity, confidence, evidence, explanation, and remediation guidance. The wording is intentionally cautious because a static indicator is not automatically a confirmed vulnerability.

Malware triage

APKScope includes an offline heuristic triage score from 0 to 100. The score helps decide which authorized APKs deserve deeper manual analysis.

The triage layer looks for signals such as:

•
high-risk permissions, including SMS, microphone, camera, location, overlay, and package-install permissions;

•
boot-persistence indicators;

•
accessibility-service indicators;

•
shell or process-execution strings;

•
dynamic code-loading indicators such as DexClassLoader;

•
native libraries;

•
multiple independent suspicious signals;

•
risky combinations such as a debuggable application that allows cleartext traffic.

The result is grouped into one of these categories:

•
no-obvious-indicators — no configured heuristic matched;

•
low-risk — one or more weak indicators were found;

•
suspicious — multiple or stronger indicators need review;

•
high-risk — several strong indicators deserve deeper analysis.

This is deliberately not marketed as a full antivirus. APKScope does not guarantee that an APK is safe and does not claim to detect every threat.

Features

•
Offline, local-only APK inspection

•
Dependency-free binary Android XML parsing for common manifests

•
Explainable security rules with stable rule IDs

•
Severity, confidence, evidence, and remediation for findings

•
Offline malware-triage scoring with transparent local signatures

•
ZIP entry, size, path, and compression-ratio safety checks

•
Terminal output

•
JSON reports for automation

•
Markdown reports for documentation

•
Escaped HTML reports for local review

•
SARIF 2.1.0 output for security-tooling workflows

•
Synthetic APK fixture generation

•
Unit and integration tests

•
Ruff linting

•
GitHub Actions CI

•
No AI, no external API, and no live target scanning

Installation

APKScope requires Python 3.11 or newer.

Bash


git clone https://github.com/Almabkhan/APKScope.git
cd APKScope

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
pip install -e '.[dev]'



Quick start

Create a small synthetic APK for local testing:

Bash


apkscope create-fixture --output /tmp/sample.apk



Scan it in the terminal:

Bash


apkscope scan /tmp/sample.apk --format text



Create a JSON report:

Bash


apkscope scan /tmp/sample.apk \\
  --format json \\
  --output reports/sample.json



Create a Markdown report:

Bash


apkscope scan /tmp/sample.apk \\
  --format markdown \\
  --output reports/sample.md



Create an HTML report:

Bash


apkscope scan /tmp/sample.apk \\
  --format html \\
  --output reports/sample.html



Create a SARIF report:

Bash


apkscope scan /tmp/sample.apk \\
  --format sarif \\
  --output reports/sample.sarif



The scanner reads the APK locally. The scan itself does not require Wi-Fi or mobile data after installation and dependencies are already available.

Example terminal output

Plain Text


Package: com.example.training
APK SHA-256: <sha256>
Findings: 9
Threat triage: low-risk (10/100)
[HIGH] APK-MANIFEST-001 Exported component without declared permission | activity .AdminActivity
[MEDIUM] APK-NETWORK-001 Cleartext traffic is allowed | application android:usesCleartextTraffic="true"
[INFO] APK-DEX-001 DEX bytecode is packaged | classes.dex



Project structure

Plain Text


APKScope/
├── .github/
│   └── workflows/
│       └── ci.yml                  tests and linting on GitHub Actions
├── docs/
│   ├── architecture.md            data flow and design decisions
│   ├── detection-rules.md          rule meanings and limitations
│   ├── ethical-use.md              authorized-use guidance
│   └── malware-triage.md           triage scope and limitations
├── src/
│   └── apkscope/
│       ├── __init__.py
│       ├── __main__.py
│       ├── binaryxml.py             binary Android XML parser
│       ├── cli.py                   command-line interface
│       ├── loader.py                safe APK and manifest inspection
│       ├── models.py                application and finding data models
│       ├── triage.py                offline malware-triage scoring
│       ├── reports/
│       │   ├── __init__.py
│       │   └── render.py             text, JSON, Markdown, HTML, and SARIF output
│       └── rules/
│           ├── __init__.py
│           └── checks.py             explainable security rules
├── tests/
│   ├── fixtures/
│   │   └── README.md
│   └── test_apkscope.py
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
├── README.md
└── SECURITY.md



Tests and quality checks

Run the test suite:

Bash


pytest -q



Run the linter:

Bash


ruff check .



The repository's GitHub Actions workflow runs tests and linting on Python 3.11 and 3.12.

Current limitations

APKScope is not a complete mobile penetration-testing framework. It does not perform:

•
dynamic analysis or Android emulator testing;

•
Frida instrumentation or runtime process monitoring;

•
complete DEX disassembly or semantic code analysis;

•
native-library reverse engineering;

•
full certificate trust, expiry, or signature verification;

•
complete certificate-pinning verification;

•
full network-security XML policy analysis;

•
full OWASP MASVS coverage;

•
cloud reputation lookups or guaranteed antivirus detection.

The binary XML parser supports common Android manifests. Vendor-specific or malformed manifests may still be reported as unsupported. Packaged-text and malware-triage checks are lightweight heuristics. They can miss obfuscated content and can flag harmless strings or legitimate application behavior.

Responsible use

Only scan APKs that you own or have explicit permission to assess. Do not publish private APKs, proprietary application contents, credentials, or sensitive scan reports in public issues or pull requests.

APK files are untrusted input. APKScope does not execute application code, but malformed archives can still consume system resources. Use normal operating-system permissions. Do not place this scanner behind an internet-facing upload endpoint without authentication, file-size limits, timeouts, isolation, and a careful privacy policy.

Read SECURITY.md and docs/ethical-use.md before scanning anything other than the included synthetic fixture.

Roadmap

Possible future improvements include verified APK certificate parsing, deeper DEX and native-code analysis, more precise packaged-secret rules, network-security XML content checks, and more positive and negative regression fixtures.

Dynamic analysis, emulator integration, and Frida instrumentation are intentionally outside the scope of this offline release. They should only be added with a properly isolated and authorized Android-analysis workflow.

Project status

Current release: 0.3.0

APKScope is an independent educational portfolio project. It is not affiliated with Android, Google, OWASP, or any commercial security product.

License

APKScope is released under the MIT License. See LICENSE.

