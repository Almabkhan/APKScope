# APKScope architecture

APKScope has five deliberately small layers:

1. **Loader** opens the APK as a ZIP archive, calculates its SHA-256, applies entry and decompression limits, and reads bounded text files without executing application code.
2. **Manifest parser** parses text Android XML and common binary Android XML into the same application model.
3. **Inventory** records signing metadata files, DEX files, native libraries, and referenced network-security configuration.
4. **Rules** receive the parsed application model and return structured findings. Rules do not make network requests.
5. **Triage** combines transparent local indicators into a bounded risk score and category.
6. **Reports** render the same findings and triage result as terminal text, JSON, Markdown, escaped HTML, or SARIF.

Each finding contains a stable rule ID, severity, confidence, evidence, rationale, remediation, and a manual-review flag. Static indicators are not presented as confirmed vulnerabilities.

## Data flow

```text
APK file -> bounded ZIP read -> manifest/application model -> inventory -> independent rules -> report
```

The project uses the Python standard library in its first release so behaviour is easy to inspect and the scanner has no unexpected network dependency. It does not perform dynamic analysis, execute DEX/native code, emulate Android, or provide Frida instrumentation.
