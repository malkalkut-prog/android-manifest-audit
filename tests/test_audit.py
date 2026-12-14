import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from manifest_audit import audit

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.test">
    <uses-permission android:name="android.permission.READ_SMS"/>
    <application android:debuggable="true" android:allowBackup="false"
                 android:usesCleartextTraffic="true">
        <activity android:name=".Exported" android:exported="true"/>
        <activity android:name=".Main" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
            </intent-filter>
        </activity>
        <service android:name=".Safe" android:exported="false"/>
    </application>
</manifest>
"""


def run(xml):
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(xml)
    try:
        return audit(f.name)
    finally:
        os.unlink(f.name)


def test_flags_debuggable_and_cleartext():
    messages = [m for _, m in run(MANIFEST)]
    assert "android:debuggable=true" in messages
    assert "usesCleartextTraffic=true" in messages


def test_flags_sensitive_permission():
    assert ("MEDIUM", "Sensitive permission: READ_SMS") in run(MANIFEST)


def test_exported_component_flagged_but_launcher_and_private_not():
    messages = [m for _, m in run(MANIFEST)]
    assert any(".Exported" in m for m in messages)
    assert not any(".Main" in m for m in messages)
    assert not any(".Safe" in m for m in messages)


def test_allow_backup_false_not_flagged():
    assert not any("allowBackup" in m for _, m in run(MANIFEST))


def test_network_security_config(tmp_path):
    xml_dir = tmp_path / "res" / "xml"
    xml_dir.mkdir(parents=True)
    (xml_dir / "nsc.xml").write_text(
        '<network-security-config>'
        '<base-config cleartextTrafficPermitted="true">'
        '<trust-anchors><certificates src="user"/></trust-anchors>'
        '</base-config></network-security-config>'
    )
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:networkSecurityConfig="@xml/nsc"/></manifest>'
    )
    messages = [m for _, m in audit(str(manifest))]
    assert "Cleartext allowed in base-config" in messages
    assert "User CAs trusted in base-config" in messages
