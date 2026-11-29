# APKScope

**Offline Android APK Static Security Assessment Toolkit**

APKScope is a small, explainable Python tool for reviewing Android APK files for common security indicators. It works locally: it opens an APK as an archive, reads the manifest and selected packaged text files, applies transparent security rules, and produces a report that a human reviewer can understand.

This project was built for ethical-hacking practice and mobile application security learning. APKScope does not install or execute APKs, connect to an Android device, scan live applications, or upload files to an online service.

> APKScope is an educational static-analysis tool. Its findings are indicators that need manual verification, not proof that an application is exploitable or unsafe.

## Why this project exists

Many beginner security tools only print a warning and leave the user guessing about what happened. APKScope takes a more useful approach: every result has a rule ID, severity, confidence, evidence, explanation, and remediation advice.

The project is intentionally written in a straightforward style. The goal is not to hide the analysis behind a large framework. The goal is to make the rules easy to read, test, discuss, and improve.

## What APKScope checks

The current release reviews the following areas:

- exported Android activities, services, receivers, and providers without an obvious permission;
- `android:debuggable="true"`;
- `android:allowBackup="true"`;
- `android:usesCleartextTraffic="true"`;
- selected sensitive or dangerous permissions;
- URL-like strings in packaged text files;
- credential-like assignments in packaged text files;
- APK SHA-256, archive size information, package name, version, and file inventory.

A result is deliberately phrased as an indicator. For example, an exported activity may be intentionally public, and a URL in an asset file may not be a secret. The report tells the reviewer what to verify instead of presenting every match as a confirmed vulnerability.

## Example finding

```text
[HIGH] APK-MANIFEST-001 Exported component without declared permission
Confidence: medium
Evidence: activity .AdminActivity
Why it matters: Another application may be able to reach this exported component without the component declaring a permission.
Remediation: Set android:exported="false" when external access is not required, or protect the component with an appropriate permission.
```

## Features

- Local-only APK inspection
- Human-readable rule definitions
- Stable rule IDs such as `APK-MANIFEST-001`
- Severity and confidence on every finding
- Evidence and remediation guidance
- SHA-256 hash of the analyzed APK
- Binary AndroidManifest.xml parsing for common real APKs
- APK signing-file inventory, DEX inventory, and native-library inventory
- Network security configuration reference detection
- ZIP entry, size, path, and compression-ratio safety checks
- Terminal output
- JSON reports for automation
- Markdown reports for documentation
- Escaped HTML reports for sharing and review
- SARIF 2.1.0 output for security-tooling workflows
- Synthetic APK fixture generation
- Unit and integration tests
- Ruff linting
- GitHub Actions CI
- Offline malware-triage score with transparent local signatures
- Suspicious permission, persistence, spyware, shell, and dynamic-loading indicators
- No AI, no external API, and no live target scanning

## Installation

APKScope requires Python 3.11 or newer.

```bash
git clone https://github.com/Almabkhan/apkscope.git
cd apkscope

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
pip install -e '.[dev]'
```

## Quick start

Create a tiny synthetic APK for local testing:

```bash
apkscope create-fixture --output /tmp/sample.apk
```

Scan it in the terminal:

```bash
apkscope scan /tmp/sample.apk --format text
```

Create a JSON report:

```bash
apkscope scan /tmp/sample.apk \\
  --format json \\
  --output reports/sample.json
```

Create an HTML report:

```bash
apkscope scan /tmp/sample.apk \\
  --format html \\
  --output reports/sample.html
```

Create a SARIF report for a code-scanning style workflow:

```bash
apkscope scan /tmp/sample.apk \\
  --format sarif \\
  --output reports/sample.sarif
```

The HTML report is designed for local review. It escapes values before placing them in the document and clearly states that the results require human verification.

## Malware triage (not antivirus)

APKScope also provides an offline heuristic triage score. It looks for combinations such as high-risk permissions, boot persistence, accessibility or shell-related strings, dynamic code loading indicators, native code, and risky release configuration. Results are grouped as `no-obvious-indicators`, `low-risk`, `suspicious`, or `high-risk`.

This is deliberately not marketed as an antivirus. A low score does not prove that an APK is safe, and a high score does not prove that it is malware. The score is a fast way to decide which authorized APKs deserve deeper manual analysis.

## Test and quality checks

Run the test suite:

```bash
pytest
```

Run the linter:

```bash
ruff check .
```

The tests use a synthetic APK generated during the test run. No real application, private APK, or real credential is stored in this repository.

## Project structure

```text
apkscope/
├── src/apkscope/
│   ├── cli.py                    command-line interface
│   ├── loader.py                 safe APK and manifest inspection
│   ├── models.py                 application and finding data models
│   ├── rules/checks.py           explainable security rules
│   └── reports/render.py         text, JSON, Markdown, HTML, and SARIF output
├── tests/                        regression and integration tests
├── docs/
│   ├── architecture.md          data flow and design decisions
│   ├── detection-rules.md        rule meanings and limitations
│   └── ethical-use.md            authorized-use guidance
├── pyproject.toml                packaging and development tools
├── SECURITY.md                   security and responsible-use policy
└── .github/workflows/ci.yml      automated tests and linting
```

## Current limitations

This is the first portfolio release, not a complete mobile penetration-testing suite. The current version does not perform dynamic analysis, emulator testing, Frida instrumentation, native-library reverse engineering, complete DEX analysis, certificate pinning verification, or full OWASP MASVS coverage.

APKScope includes a dependency-free parser for common binary Android XML manifests. Vendor-specific or malformed binary XML can still be reported as unsupported rather than silently producing an incomplete result.

The packaged-text checks are intentionally lightweight heuristics. They can miss obfuscated values and can also flag harmless configuration strings. Always inspect the evidence and verify findings against the application design.

## Responsible use

Only scan APKs that you own or have explicit permission to assess. Do not use APKScope to analyze private applications and publish their contents, and do not treat a scan report as authorization to test an application at runtime.

APK files are untrusted input. APKScope does not execute application code, but malformed archives can still consume system resources. Use normal operating-system permissions and avoid placing this scanner behind an internet-facing upload endpoint without adding authentication, file-size limits, timeouts, and isolation.

Read [SECURITY.md](SECURITY.md) and [docs/ethical-use.md](docs/ethical-use.md) before using the tool with anything other than the included synthetic fixture.

## Roadmap

Planned improvements include verified APK certificate parsing, deeper DEX and native-code analysis, more precise packaged-secret rules, network-security XML content checks, and a larger set of positive and negative regression cases. Dynamic analysis, emulator integration, and Frida instrumentation remain outside this offline release and are not silently claimed as supported.

## Project status

Current release: **0.3.0**

This is an independent educational portfolio project. It is not affiliated with Android, Google, OWASP, or any commercial security product.

## License

APKScope is released under the MIT License. See [LICENSE](LICENSE).
