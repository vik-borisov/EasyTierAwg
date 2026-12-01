"""Build two shell-triggered Android 14 test clients from the same Java source."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import zipfile


def run(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sdk", default=os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT"), type=Path)
    args = parser.parse_args()
    if not args.sdk:
        parser.error("Pass --sdk or set ANDROID_HOME")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    android = args.sdk / "platforms/android-34/android.jar"
    build_tools = args.sdk / "build-tools/34.0.0"
    source = Path(__file__).with_name("ProbeActivity.java").resolve()
    with tempfile.TemporaryDirectory(prefix="uid-probe-") as tmp:
        work = Path(tmp)
        classes, dex = work / "classes", work / "dex"
        classes.mkdir()
        dex.mkdir()
        run("javac", "--release", "8", "-classpath", android, "-d", classes, source)
        run(build_tools / "d8", "--min-api", "29", "--lib", android, "--output", dex,
            *sorted(classes.rglob("*.class")))
        signing_env = {**os.environ, "UID_PROBE_KEY_PASS": secrets.token_hex(24)}
        key = work / "ci.jks"
        run("keytool", "-genkeypair", "-keystore", key, "-alias", "ci", "-storetype", "PKCS12",
            "-storepass:env", "UID_PROBE_KEY_PASS", "-keypass:env", "UID_PROBE_KEY_PASS",
            "-dname", "CN=Disposable CI probe", "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "2", env=signing_env)
        for variant in ("alpha", "beta"):
            dest = work / variant
            dest.mkdir()
            manifest = dest / "AndroidManifest.xml"
            manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.easytier.tools.uidprobe.{variant}" android:versionCode="1" android:versionName="1">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
    <application android:label="EasyTier probe {variant}" android:debuggable="true" android:allowBackup="false">
        <activity android:name="org.easytier.tools.probe.ProbeActivity" android:exported="true"
            android:permission="android.permission.DUMP">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>''', encoding="utf-8")
            unsigned, aligned = dest / "unsigned.apk", dest / "aligned.apk"
            signed = out / (variant + ".apk")
            run(build_tools / "aapt2", "link", "-I", android, "--manifest", manifest, "-o", unsigned)
            with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as apk:
                apk.write(dex / "classes.dex", "classes.dex")
            run(build_tools / "zipalign", "-f", "4", unsigned, aligned)
            run(build_tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "ci",
                "--ks-pass", "env:UID_PROBE_KEY_PASS", "--v4-signing-enabled", "false",
                "--out", signed, aligned, env=signing_env)
            run(build_tools / "apksigner", "verify", signed)


if __name__ == "__main__":
    main()
