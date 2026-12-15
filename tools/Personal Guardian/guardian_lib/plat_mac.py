"""macOS specifics."""
import plistlib
from pathlib import Path

from .core import HOME, finding, run

KNOWN = {"rapportd": "Handoff/Continuity", "ControlCe": "AirPlay Receiver"}


def settings():
    out = []
    fv = run(["fdesetup", "status"])
    if fv and "On" not in fv:
        out.append(finding("settings", "high", "Disk encryption (FileVault) is off", fv, "System Settings → Privacy & Security → FileVault → On"))
    fw = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if fw and "enabled" not in fw.lower():
        out.append(finding("settings", "medium", "Firewall is off", fw, "System Settings → Network → Firewall → On"))
    gk = run(["spctl", "--status"])
    if gk and "enabled" not in gk:
        out.append(finding("settings", "high", "Gatekeeper is disabled", gk, "sudo spctl --master-enable (you run it)"))
    sip = run(["csrutil", "status"])
    if sip and "enabled" not in sip:
        out.append(finding("settings", "high", "System Integrity Protection is off", sip, "Re-enable from Recovery: csrutil enable"))
    if run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"]) == "0":
        out.append(finding("settings", "medium", "Automatic macOS security updates are off", "AutomaticallyInstallMacOSUpdates=0",
                           "System Settings → General → Software Update → Automatic updates → On"))
    return out


def startup_items():
    items = {}
    for d in (HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
        for p in sorted(d.glob("*.plist")) if d.exists() else []:
            try:
                pl = plistlib.loads(p.read_bytes())
                items[str(p)] = str(pl.get("Program") or (pl.get("ProgramArguments") or [""])[0])
            except Exception:
                items[str(p)] = "?"
    return items


def installed():
    apps = []
    for app in sorted(Path("/Applications").glob("*.app")):
        try:
            info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
            apps.append((info.get("CFBundleName") or app.stem, info.get("CFBundleShortVersionString", "?")))
        except Exception:
            pass
    return apps


def listeners():
    out = []
    for line in run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]).splitlines()[1:]:
        p = line.split()
        if len(p) >= 9:
            out.append((p[0], p[1], p[8]))
    return out


def secret_locations():
    return [HOME / "Downloads", HOME / "Desktop", HOME / "Documents"], [HOME / ".zsh_history", HOME / ".bash_history"]
