#!/usr/bin/env python3
"""manifest-audit: quick static check of a decoded AndroidManifest.xml."""
import json
import os
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.android.com/apk/res/android}"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
SENSITIVE = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_CALL_LOG",
    "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "WRITE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
}


def attr(el, name):
    return el.get(NS + name)


def is_launcher(comp):
    for action in comp.iter("action"):
        if attr(action, "name") == "android.intent.action.MAIN":
            return True
    return False


def audit(path):
    root = ET.parse(path).getroot()
    findings = []
    for p in root.findall("uses-permission"):
        name = (attr(p, "name") or "").split(".")[-1]
        if name in SENSITIVE:
            findings.append(("MEDIUM", f"Sensitive permission: {name}"))
    app = root.find("application")
    if app is None:
        return findings
    if attr(app, "debuggable") == "true":
        findings.append(("HIGH", "android:debuggable=true"))
    if attr(app, "allowBackup") != "false":
        findings.append(("LOW", "allowBackup enabled (default)"))
    if attr(app, "usesCleartextTraffic") == "true":
        findings.append(("MEDIUM", "usesCleartextTraffic=true"))
    findings.extend(audit_network_config(path, app))
    for kind in COMPONENTS:
        for c in app.findall(kind):
            exported = attr(c, "exported")
            has_filter = c.find("intent-filter") is not None
            if exported == "true" or (exported is None and has_filter):
                if not attr(c, "permission") and not is_launcher(c):
                    findings.append(
                        ("MEDIUM", f"Exported {kind} without permission: {attr(c, 'name')}")
                    )
    return findings


def main():
    args = sys.argv[1:]
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    if len(args) != 1:
        sys.exit("usage: manifest_audit.py [--json] AndroidManifest.xml")
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings = sorted(audit(args[0]), key=lambda f: order[f[0]])
    if as_json:
        print(json.dumps(
            [{"severity": sev, "message": msg} for sev, msg in findings],
            ensure_ascii=False, indent=2))
    else:
        for sev, msg in findings:
            print(f"[{sev}] {msg}")


def audit_network_config(manifest_path, app):
    ref = attr(app, "networkSecurityConfig")
    if not ref or not ref.startswith("@xml/"):
        return []
    base = os.path.dirname(manifest_path)
    cfg = os.path.join(base, "res", "xml", ref[5:] + ".xml")
    if not os.path.exists(cfg):
        return [("LOW", f"networkSecurityConfig not found: {ref}")]
    root = ET.parse(cfg).getroot()
    findings = []
    for el in root.iter():
        if el.tag in ("base-config", "domain-config"):
            if el.get("cleartextTrafficPermitted") == "true":
                findings.append(("MEDIUM", f"Cleartext allowed in {el.tag}"))
    for parent in root:
        if parent.tag == "debug-overrides":
            continue
        for c in parent.iter("certificates"):
            if c.get("src") == "user":
                findings.append(("MEDIUM", f"User CAs trusted in {parent.tag}"))
    return findings


if __name__ == "__main__":
    main()
