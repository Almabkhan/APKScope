# Detection rules

| Rule ID | Meaning | Default severity | Confidence |
| --- | --- | --- | --- |
| APK-MANIFEST-001 | Exported component has no declared permission | high | medium |
| APK-MANIFEST-002 | Debuggable application flag is enabled | medium | high |
| APK-MANIFEST-003 | Backup is enabled | low | medium |
| APK-NETWORK-001 | Cleartext traffic is allowed | medium | high |
| APK-NETWORK-002 | A custom network-security configuration is referenced | info | high |
| APK-PERM-001 | Dangerous permission is declared | low | high |
| APK-SIGN-001 | Signing metadata files are present | info | high |
| APK-DEX-001 | DEX bytecode is packaged | info | high |
| APK-NATIVE-001 | Native libraries are packaged | low | high |
| APK-ARCHIVE-001 | Suspicious archive path or compression characteristic | medium | high |
| APK-CODE-001 | URL or credential-like material appears in packaged text | medium | low |

These rules are indicators. A component may be intentionally public, backup may be part of a product design, a URL may be harmless, and signing metadata presence does not verify certificate trust. A human reviewer should inspect context before calling a finding a vulnerability.
