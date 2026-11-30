#!/usr/bin/env python3
"""Verify Android per-app routing using the release GUI on a fresh CI AVD."""

import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from fixture.lab import FixtureError, RoutingFixture


HERE = Path(__file__).resolve().parent
MAIN_ACTIVITY = "com.kkrainbow.easytier.MainActivity"
PROBE_PACKAGE = "org.easytier.tools.uidprobe"
VPN_DIALOG = "com.android.vpndialogs"
PERMISSION_DIALOGS = ("com.android.permissioncontroller", "com.google.android.permissioncontroller")
DNS_SERVER = "100.100.100.101"
IPV4_PREFIX = r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b"
IPV4 = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
QA_CONTROLS = {
    "Applied to the running VPN.", "Cancel", "Close", "Config File", "Create Network",
    "Create New Network", "Disable Network", "Don't allow", "Edit as File", "Exclude selected apps",
    "OK", "Only selected apps", "Run Network", "Save", "Search apps or package names",
    "Select at least one available app to use this mode.", "Standard", "VPN apps",
    f"{PROBE_PACKAGE}.beta",
}
RADIO = "android.widget.RadioButton"
CHECKBOX = "android.widget.CheckBox"
BUTTON = "android.widget.Button"
EDIT_TEXT = "android.widget.EditText"
DIAGNOSTIC_CLASSES = {RADIO, CHECKBOX, BUTTON, EDIT_TEXT, "android.widget.TextView", "android.view.View"}


class TestFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise TestFailure(message)


def command(action, *args, timeout=20, stdin=None):
    try:
        proc = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise TestFailure(f"{action} timed out after {timeout}s") from error
    require(proc.returncode == 0, f"{action} exited with status {proc.returncode}")
    return proc.stdout


def parse_vpn(dump):
    # ConnectivityService lists one NetworkAgentInfo per current network.
    # Restrict parsing to that live section, ahead of request and event history.
    header = re.search(r"(?m)^( *)Current Networks: *$", dump)
    require(header, "The connectivity dump did not contain the current networks section")
    vpns = []
    for line in dump[header.end():].splitlines():
        if line.strip() and len(line) - len(line.lstrip()) <= len(header[1]):
            break
        if not line.lstrip().startswith("NetworkAgentInfo{"):
            continue
        transports = re.search(r"Transports:\s+(\S+)", line)
        if not transports or "VPN" not in transports[1].split("|"):
            continue
        identity = re.search(r"\bnetwork\{(\d+)\}", line)
        interface = re.search(r"\bInterfaceName:\s*(tun\d+)\b", line)
        if not identity or not interface:
            continue

        def link_values(field, pattern):
            section = re.search(rf"\b{field}:\s*\[([^\]]*)\]", line)
            return sorted(set(re.findall(pattern, section[1]))) if section else []

        vpns.append({
            "networkId": int(identity[1]),
            "interface": interface[1],
            "addresses": link_values("LinkAddresses", IPV4_PREFIX),
            "routes": link_values("Routes", IPV4_PREFIX),
            "dns": link_values("DnsAddresses", IPV4),
        })
    require(len(vpns) <= 1, "More than one system VPN is active")
    return vpns[0] if vpns else None


def node_labels(node):
    return (node.get("text"), node.get("content-desc"))


def node_bounds(node):
    match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
    if match:
        left, top, right, bottom = map(int, match.groups())
        if left < right and top < bottom:
            return left, top, right, bottom
    return None


def named_radio(elements, label):
    radios = [node for node in elements if node.get("class") == RADIO and node_bounds(node)]
    named = [node for node in radios if label in node_labels(node)]
    if len(named) == 1:
        return named[0], None
    if named:
        return None, None

    # WebView may expose the input and its wrapping label as separate nodes.
    labels = [node_bounds(node) for node in elements if label in node_labels(node)]
    matches = []
    for radio in radios:
        left, top, _, bottom = node_bounds(radio)
        center = (top + bottom) // 2
        attached = [bounds for bounds in labels if bounds and left < bounds[2]
                    and bounds[1] <= center < bounds[3]]
        if attached:
            matches.append((radio, min(attached, key=lambda bounds: bounds[3] - bounds[1])))
    return matches[0] if len(matches) == 1 else (None, None)


class Android:
    def __init__(self, adb, serial, package):
        require(re.fullmatch(r"emulator-\d+", serial), "An emulator serial is required")
        self.adb = adb
        self.serial = serial
        self.package = package
        self.run = [adb, "-s", serial]
        self.last_vpn = None
        self.last_focus = None
        self.last_controls = []
        self.last_control_states = []
        self.record_app_dialog = False
        require(self.call("Check emulator identity", "shell", "getprop", "ro.kernel.qemu").strip() == "1",
                "The target is not an Android emulator")

    def call(self, action, *args, **kwargs):
        return command(action, *self.run, *args, **kwargs)

    def foreground(self):
        dump = self.call("Read focused Android window", "shell", "dumpsys", "window", "displays")
        match = re.search(r"mCurrentFocus=Window\{[^}]*?\s([\w.]+)/([\w.$]+)", dump)
        if match:
            component = match[1] + "/" + match[2]
            if self.last_focus != component:
                self.last_controls = []
                self.last_control_states = []
            self.last_focus = component
            return match[1]
        return None

    def open(self):
        result = self.call("Open EasyTier", "shell", "am", "start", "-W", "-n",
                           f"{self.package}/{MAIN_ACTIVITY}")
        require("Error:" not in result, "The EasyTier main activity did not launch")

    def vpn(self):
        self.last_vpn = parse_vpn(
            self.call("Read current Android VPN", "shell", "dumpsys", "connectivity"))
        return self.last_vpn

    def elements(self, package):
        dump = self.call("Read Android UI hierarchy", "exec-out", "uiautomator", "dump", "/dev/tty")
        start, end = dump.find("<hierarchy"), dump.rfind("</hierarchy>")
        if start < 0 or end < 0:
            return []
        try:
            tree = ET.fromstring(dump[start:end + len("</hierarchy>")])
        except ET.ParseError as error:
            raise TestFailure("The Android UI hierarchy was malformed") from error
        elements = [node.attrib for node in tree.iter("node") if node.get("package") == package]
        self.last_controls = sorted({
            label for node in elements for label in node_labels(node) if label in QA_CONTROLS
        })
        if self.record_app_dialog and package == self.package:
            states = []
            for node in elements:
                role = node.get("class")
                label = next((value for value in node_labels(node) if value in QA_CONTROLS), None)
                if label is None and role not in {RADIO, CHECKBOX}:
                    continue
                states.append({
                    "label": label,
                    "class": role if role in DIAGNOSTIC_CLASSES else None,
                    "checked": node.get("checked") == "true",
                    "enabled": node.get("enabled") == "true",
                    "bounds": node_bounds(node),
                })
            self.last_control_states = states[:32]
        return elements

    def tap_bounds(self, bounds):
        left, top, right, bottom = bounds
        self.call("Activate visible Android control", "shell", "input", "tap",
                  str((left + right) // 2), str((top + bottom) // 2))

    def tap(self, *labels, package=None, class_name=None, timeout=35, scroll=False):
        package = package or self.package
        deadline = time.monotonic() + timeout
        scrolled = 0
        while time.monotonic() < deadline:
            foreground = self.foreground()
            if foreground in PERMISSION_DIALOGS and package == self.package:
                # The test makes no use of notifications.
                self.tap("permission_deny_button", "Don't allow", package=foreground, timeout=8)
                continue
            if foreground != package:
                time.sleep(0.5)
                continue
            elements = self.elements(package)
            targets = []
            for node in elements:
                values = (*node_labels(node), node.get("resource-id", "").rsplit("/", 1)[-1])
                matches_class = class_name is not None and class_name == node.get("class")
                if not matches_class and not any(label in values for label in labels):
                    continue
                if node.get("enabled") == "false":
                    continue
                bounds = node_bounds(node)
                if bounds:
                    targets.append(bounds)
            if targets:
                # The editor textarea is larger than any text controls behind its modal.
                find_target = max if class_name == EDIT_TEXT else min
                # The actual click also works on the accessible label inside a WebView button.
                self.tap_bounds(find_target(targets, key=lambda b: (b[2] - b[0]) * (b[3] - b[1])))
                return
            if scroll and elements and scrolled < 8:
                # This display is configured by the workflow. Swipe inside the profile content.
                self.call("Scroll profile form", "shell", "input", "swipe", "540", "1550", "540", "500", "350")
                scrolled += 1
            else:
                time.sleep(0.5)
        raise TestFailure(f"Did not see enabled control {labels or class_name} in {package}")

    def wait_text(self, label, timeout=35):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.foreground() == self.package and any(
                    label in node_labels(node)
                    for node in self.elements(self.package)):
                return
            time.sleep(0.5)
        raise TestFailure(f"EasyTier did not show {label!r}")

    def hide_keyboard(self):
        state = self.call("Check whether the keyboard is visible", "shell", "dumpsys", "input_method")
        if "mInputShown=true" in state and self.foreground() == self.package:
            self.call("Hide the keyboard", "shell", "input", "keyevent", "KEYCODE_BACK")

    def start_profile(self, path, *create_labels):
        self.tap(*create_labels)
        # Enter the synthetic profile through the normal editor. Android's system file picker
        # may not identify local .toml files as application/toml, which the import button filters.
        self.tap("Edit as File")
        self.tap(class_name=EDIT_TEXT)
        raw = path.read_text(encoding="ascii")
        require(re.fullmatch(r"[\n -~]+", raw) and "%" not in raw and len(raw) < 8000,
                "The synthetic profile cannot be entered losslessly through Android input")
        keys = ["input keycombination KEYCODE_CTRL_LEFT KEYCODE_A", "input keyevent KEYCODE_DEL"]
        for line in raw.splitlines():
            if line:
                keys.append("input text " + shlex.quote(line.replace(" ", "%s")))
            keys.append("input keyevent KEYCODE_ENTER")
        require(self.foreground() == self.package, "The EasyTier editor lost focus")
        self.call("Enter the synthetic profile in the editor", "shell", "sh", timeout=100,
                  stdin="set -e\n" + "\n".join(keys) + "\n")
        self.hide_keyboard()
        self.tap("Save")
        self.tap("Run Network", scroll=True, timeout=45)

    def wait_vpn(self, lab, second=False, allow_consent=False):
        deadline = time.monotonic() + 55
        while time.monotonic() < deadline:
            foreground = self.foreground()
            if foreground == VPN_DIALOG and allow_consent:
                self.tap("button1", "OK", package=VPN_DIALOG, timeout=10)
            elif foreground in PERMISSION_DIALOGS:
                self.tap("permission_deny_button", "Don't allow", package=foreground, timeout=8)
            vpn = self.vpn()
            if vpn:
                addresses = {value.split("/")[0] for value in vpn["addresses"]}
                expected = {lab.client_ip, lab.second_ip} if second else {lab.client_ip}
                if expected <= addresses:
                    check_routes(vpn, lab, second)
                    return vpn
            time.sleep(0.7)
        raise TestFailure("The VPN did not publish the expected local profile addresses")

    def wait_no_vpn(self):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if self.vpn() is None:
                return
            time.sleep(0.7)
        raise TestFailure("The Android VPN stayed active after its last allowed app was removed")

    def open_app_dialog(self):
        self.open()
        self.record_app_dialog = True
        self.tap("VPN apps")

    def select_radio(self, label):
        deadline = time.monotonic() + 28
        clicks = 0
        while time.monotonic() < deadline:
            if self.foreground() == self.package:
                radio, label_bounds = named_radio(self.elements(self.package), label)
                if radio and radio.get("checked") == "true":
                    return
                if radio and radio.get("enabled") == "true" and clicks < 4:
                    bounds = label_bounds if clicks % 2 and label_bounds else node_bounds(radio)
                    self.tap_bounds(bounds)
                    clicks += 1
            time.sleep(0.5)
        raise TestFailure(f"EasyTier did not check the {label!r} radio")

    def close_app_dialog(self):
        self.tap("Cancel")
        self.record_app_dialog = False

    def check_empty_include(self):
        self.open_app_dialog()
        self.select_radio("Only selected apps")
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            if self.foreground() == self.package:
                saves = [node for node in self.elements(self.package)
                         if node.get("class") == BUTTON and "Save" in node_labels(node)]
                if saves and all(button.get("enabled") == "false" for button in saves):
                    self.close_app_dialog()
                    return
            time.sleep(0.5)
        raise TestFailure("The empty include draft did not disable Save")

    def select_beta(self, mode):
        require(self.vpn(), "No running VPN before changing app routing")
        self.open_app_dialog()
        self.select_radio(mode)
        self.tap("Search apps or package names")
        self.call("Find the beta probe", "shell", "input", "text", f"{PROBE_PACKAGE}.beta")
        self.hide_keyboard()
        self.wait_text(f"{PROBE_PACKAGE}.beta")
        # The selection is retained when changing modes. Inspect the only filtered row.
        choices = [node for node in self.elements(self.package) if node.get("class") == CHECKBOX]
        require(len(choices) == 1, "Expected exactly one beta probe checkbox")
        if choices[0].get("checked") != "true":
            self.tap(class_name=CHECKBOX)
        self.tap("Save")
        self.wait_text("Applied to the running VPN.", timeout=45)
        self.close_app_dialog()


def check_routes(vpn, lab, second=False):
    routes = set(vpn["routes"])
    require("0.0.0.0/0" not in routes, "The split-CIDR fixture unexpectedly installed an IPv4 default route")
    require("10.0.2.2/32" in routes, "The Android VPN lacks the AWG endpoint /32")
    require(lab.client_cidr in routes, "The Android VPN lacks the exact primary overlay route")
    require(DNS_SERVER in vpn["dns"] and f"{DNS_SERVER}/32" in routes,
            "The Android VPN lacks its MagicDNS server or route")
    if second:
        require(lab.second_cidr in routes, "The Android VPN lacks the exact second overlay route")


def wait_direct(lab, previous=None):
    deadline = time.monotonic() + (20 if previous else 105)
    while time.monotonic() < deadline:
        peer = lab.snapshot()
        if peer.get("direct") and peer.get("connection_id") and peer.get("peer_id") == peer.get("next_hop_peer_id"):
            if previous is None or (
                peer["connection_id"] == previous["connection_id"]
                and peer["rx_bytes"] > previous["rx_bytes"]
                and peer["tx_bytes"] > previous["tx_bytes"]
            ):
                return peer
        time.sleep(1)
    if previous:
        raise TestFailure("The new direct AWG connection did not carry traffic in both directions")
    raise TestFailure("No direct AWG connection appeared on the fixture")


def run_probe(android, lab, name):
    output = command(f"Run {name} connectivity probe", sys.executable, HERE / "probes/run_probe.py",
                     name, lab.ip, lab.host, str(lab.probe_port), "--marker", lab.marker,
                     "--serial", android.serial, "--adb", android.adb, timeout=95)
    data = json.loads(output)
    require(data["package"] == f"{PROBE_PACKAGE}.{name}" and type(data["uid"]) is int,
            f"Unexpected process identity for {name} probe")
    return {
        "uid": data["uid"],
        "usesVpn": data["network"].get("vpn"),
        "interface": data["network"].get("iface"),
        "ipConnection": data["tcpByIp"]["connected"],
        "ipReply": data["tcpByIp"]["markerMatch"],
        "freshDns": data["dnsA"]["uncached"],
        "overlayDns": lab.ip in data["dnsA"].get("answers", []),
        "nameConnection": data["tcpByName"]["connected"],
        "nameReply": data["tcpByName"]["markerMatch"],
    }


def check_probe(name, result, selected):
    require(result["freshDns"] is True, f"{name} did not perform a fresh DNS query: {result}")
    for key in ("usesVpn", "ipConnection", "ipReply", "overlayDns", "nameConnection", "nameReply"):
        require(result[key] is selected, f"{name} returned unexpected {key}: {result}")


def run_matrix(android, lab, apk, probe_dir, report):
    def stage(name):
        report["stage"] = name
        print(name, flush=True)

    report["targets"] = {"awg": lab.awg_target, "overlay": lab.ip, "magicDns": lab.host}
    stage("Install the release and the two independent UID probes")
    require(not android.vpn(), "The emulator already has an active VPN")
    packages = android.call("Check installed test packages", "shell", "pm", "list", "packages")
    for name in (android.package, f"{PROBE_PACKAGE}.alpha", f"{PROBE_PACKAGE}.beta"):
        require(f"package:{name}" not in packages.splitlines(), f"The emulator already contains {name}")
    command("Build the UID probes", sys.executable, HERE / "probes/build.py",
            "--out", probe_dir, timeout=120)
    android.call("Install EasyTier release", "install", apk, timeout=90)
    for name in ("alpha", "beta"):
        android.call(f"Install the {name} probe", "install", probe_dir / f"{name}.apk", timeout=45)

    stage("Start the primary VPN before the AWG peer")
    android.open()
    android.start_profile(lab.android_profile, "Create Network", "Create New Network")
    original = android.wait_vpn(lab, allow_consent=True)
    report["vpnBeforeAwg"] = original
    lab.start()
    first_peer = wait_direct(lab)
    report["awg"] = {"initial": first_peer}
    require(android.vpn() == original, "The TUN changed during the initial direct AWG handshake")

    def check_mode(name, alpha, beta, second=False):
        before = android.wait_vpn(lab, second=second)
        case = {"vpn": before, "probes": {}}
        report["modes"][name] = case
        for probe, selected in (("alpha", alpha), ("beta", beta)):
            result = run_probe(android, lab, probe)
            case["probes"][probe] = result
            check_probe(probe, result, selected)
            require(not selected or result["interface"] == before["interface"],
                    f"{probe} did not use the reported EasyTier interface")
        require(case["probes"]["alpha"]["uid"] != case["probes"]["beta"]["uid"],
                "Both probes unexpectedly share an Android UID")
        require(android.vpn() == before, f"The Android VPN changed while measuring {name}")

    stage("Check the default standard policy")
    check_mode("standard", True, True)
    stage("Check that an empty include draft cannot be saved")
    android.check_empty_include()
    require(android.vpn() == original, "Canceling an empty include draft changed the Android VPN")
    report["emptyIncludeDraft"] = "Save disabled and Cancel preserved the active VPN"
    stage("Apply the exclude policy to the running VPN")
    android.select_beta("Exclude selected apps")
    check_mode("excludeBeta", True, False)
    stage("Apply the include policy to the running VPN and force a fresh AWG handshake")
    android.select_beta("Only selected apps")
    before_reconnect = android.wait_vpn(lab)
    lab.stop()
    require(android.vpn() == before_reconnect, "The Android VPN stopped when the AWG peer went away")
    lab.start()
    new_peer = wait_direct(lab)
    report["awg"]["reconnected"] = new_peer
    require(new_peer["generation"] != first_peer["generation"], "The AWG fixture was not restarted")
    require(new_peer["connection_id"] != first_peer["connection_id"],
            "The AWG reconnect did not produce a new connection")
    require(android.vpn() == before_reconnect, "The Android VPN changed during AWG reconnection")
    check_mode("includeBeta", False, True)
    after_data = wait_direct(lab, previous=new_peer)
    require(android.vpn() == before_reconnect, "The Android VPN changed while measuring AWG traffic")
    report["awg"]["afterData"] = after_data

    stage("Verify two active profiles share one Android VPN and app policy")
    android.open()
    android.start_profile(lab.second_profile, "Create New Network")
    check_mode("twoProfilesIncludeBeta", False, True, second=True)

    stage("Remove the disposable beta probe while it is the only allowed app")
    android.call("Background EasyTier", "shell", "input", "keyevent", "KEYCODE_HOME")
    removed = android.call("Remove the disposable beta probe", "uninstall", f"{PROBE_PACKAGE}.beta")
    require(removed.strip() == "Success", "Android did not remove the disposable beta probe")
    android.wait_no_vpn()
    alpha = run_probe(android, lab, "alpha")
    check_probe("alpha", alpha, False)
    require(android.vpn() is None, "The Android VPN fell back to a running mode after the removal")
    report["afterBetaRemoval"] = {"vpn": None, "alpha": alpha}

    stage("Reinstall the disposable beta probe and resume the saved include policy")
    android.call("Reinstall the disposable beta probe", "install", probe_dir / "beta.apk", timeout=45)
    android.open()
    check_mode("afterBetaReinstall", False, True, second=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", required=True)
    parser.add_argument("--app-package", default="com.kkrainbow.easytier.awgpreview")
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    report = {"result": "failed", "stage": "Initialize the isolated test", "modes": {}}
    android = None
    try:
        android = Android(args.adb, args.serial, args.app_package)
        with tempfile.TemporaryDirectory(prefix="easytier-routing-") as directory:
            work = Path(directory)
            fixture_dir = work / "fixture"
            fixture_dir.mkdir(mode=0o700)
            with RoutingFixture(fixture_dir, args.core.resolve(), args.cli.resolve()) as lab:
                run_matrix(android, lab, args.apk.resolve(), work / "probes", report)
        report["result"] = "passed"
    except (TestFailure, FixtureError) as error:
        report["error"] = str(error)
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        # Unexpected command/library errors may contain fixture contents.
        report["error"] = f"Unexpected {type(error).__name__} while executing this stage"
    finally:
        if android:
            report["lastObservedVpn"] = android.last_vpn
            if report["result"] != "passed":
                report["lastFocusedComponent"] = android.last_focus
                report["lastVisibleControls"] = android.last_controls
                report["lastControlStates"] = android.last_control_states
        args.results.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if report["result"] != "passed":
        print(json.dumps({key: value for key, value in report.items() if key != "modes"}), file=sys.stderr)
        return 1
    print("Android per-app routing checks passed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
