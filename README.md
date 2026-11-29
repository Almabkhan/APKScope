# APKScope

**Offline Android APK security assessment and malware-triage toolkit**

APKScope is a local Python tool for examining Android APK files. It reads the APK without installing or running it, checks its manifest and packaged files, and produces security findings that are easy to review.

It is useful for Android developers, cybersecurity students, and authorized security testing. The tool works offline after installation: it does not upload APKs, use an online API, connect to a phone, or contact a reputation service.

## What it checks

APKScope looks for common security indicators, including:

- Exported activities, services, receivers, and providers without an obvious permission
- `android:debuggable="true"`
- `android:allowBackup="true"`
- `android:usesCleartextTraffic="true"`
- Sensitive and dangerous permissions
- URL-like strings and credential-like assignments in packaged text files
- Common binary Android XML manifests
- APK SHA-256 hash and archive information
- Signing-related files inside `META-INF/`
- DEX files and native `.so` libraries
- Network-security configuration references
- Suspicious archive paths and unusual compression ratios

Each finding includes a rule ID, severity, confidence, evidence, explanation, and suggested remediation. Findings are indicators for review, not automatic proof of a vulnerability.

## Offline malware triage

APKScope also creates a heuristic threat score from 0 to 100. It checks for combinations of signals such as:

- SMS, microphone, camera, location, overlay, and package-install permissions
- Boot-persistence indicators
- Accessibility-service indicators
- Shell and process-execution strings
- Dynamic code loading indicators such as `DexClassLoader`
- Native libraries
- Multiple suspicious signals appearing together
- Risky combinations such as a debuggable app allowing cleartext traffic

The result is placed into one of these categories:

- `no-obvious-indicators`
- `low-risk`
- `suspicious`
- `high-risk`

The score is meant to help prioritize manual analysis. It is not an antivirus verdict. A low score does not prove that an APK is safe, and a high score does not prove that it is malware.

## Installation

APKScope requires Python 3.11 or newer.

```bash
git clone https://github.com/Almabkhan/APKScope.git
cd APKScope

python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

On Windows, activate the environment with:

```bash
.venv\Scripts\activate
```

## Usage

Create a small APK fixture for testing:

```bash
apkscope create-fixture --output /tmp/sample.apk
```

Scan an APK in the terminal:

```bash
apkscope scan /tmp/sample.apk --format text
```

Create a JSON report:

```bash
apkscope scan /tmp/sample.apk \
  --format json \
  --output reports/sample.json
```

Create a Markdown report:

```bash
apkscope scan /tmp/sample.apk \
  --format markdown \
  --output reports/sample.md
```

Create an HTML report:

```bash
apkscope scan /tmp/sample.apk \
  --format html \
  --output reports/sample.html
```

Create a SARIF report:

```bash
apkscope scan /tmp/sample.apk \
  --format sarif \
  --output reports/sample.sarif
```

The scan itself does not need Wi-Fi or mobile data once the project and its dependencies are installed.

## Example output

```text
Package: com.example.training
APK SHA-256: <sha256>
Findings: 9
Threat triage: low-risk (10/100)
[HIGH] APK-MANIFEST-001 Exported component without declared permission | activity .AdminActivity
[MEDIUM] APK-NETWORK-001 Cleartext traffic is allowed | application android:usesCleartextTraffic="true"
[INFO] APK-DEX-001 DEX bytecode is packaged | classes.dex
```

## Project structure

```text
APKScope/
├── .github/
│   └── workflows/
│       └── ci.yml
├── docs/
│   ├── architecture.md
│   ├── detection-rules.md
│   ├── ethical-use.md
│   └── malware-triage.md
├── src/
│   └── apkscope/
│       ├── __init__.py
│       ├── __main__.py
│       ├── binaryxml.py
│       ├── cli.py
│       ├── loader.py
│       ├── models.py
│       ├── triage.py
│       ├── reports/
│       │   ├── __init__.py
│       │   └── render.py
│       └── rules/
│           ├── __init__.py
│           └── checks.py
├── tests/
│   ├── fixtures/
│   │   └── README.md
│   └── test_apkscope.py
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
├── SECURITY.md
└── pyproject.toml
```

## Testing

Run the tests:

```bash
pytest -q
```

Run the linter:

```bash
ruff check .
```

GitHub Actions runs the tests and linter on Python 3.11 and Python 3.12.

## Limitations

APKScope is a static-analysis and triage tool. It does not perform:

- Dynamic analysis or Android emulator testing
- Frida instrumentation or runtime monitoring
- Complete DEX disassembly
- Native-library reverse engineering
- Full certificate verification
- Complete certificate-pinning analysis
- Full network-security XML analysis
- Full OWASP MASVS coverage
- Guaranteed antivirus or malware detection

The binary XML parser supports common Android manifests. Obfuscated code, hidden behavior, and harmless configuration strings can cause missed findings or false positives. Review the evidence manually.

## Responsible use

Only scan APKs that you own or have permission to assess. Do not publish private APKs, proprietary application files, credentials, or sensitive reports in public issues or pull requests.

APKScope does not execute APK code, but malformed archives can still consume system resources. Use normal operating-system permissions and do not expose the scanner as a public upload service without authentication, size limits, timeouts, isolation, and a privacy policy.

## License

APKScope is released under the MIT License. See [LICENSE](LICENSE).
