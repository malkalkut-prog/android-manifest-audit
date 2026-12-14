# android-manifest-audit
Small dependency-free script that flags risky settings in a decoded AndroidManifest.xml.

## Usage
    apktool d app.apk -o out
    python3 manifest_audit.py out/AndroidManifest.xml

## Notes
This is a first-pass review aid. Findings are points to review, not confirmed vulnerabilities.
Use only on apps you own or are authorized to test.

## JSON output
    python3 manifest_audit.py --json out/AndroidManifest.xml

## Tests
    python3 -m pytest -q

## Checks
- Sensitive permissions, debuggable, allowBackup, cleartext traffic
- Exported components without permission
- networkSecurityConfig: cleartext allowed, user CAs trusted

![tests](https://github.com/malkalkut-prog/android-manifest-audit/actions/workflows/tests.yml/badge.svg)
